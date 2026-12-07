//! The Start Menu and Desktop shortcuts, through the shell's `IShellLinkW`.
//! A hidden PowerShell child is one of the dropper patterns Defender flags.

use std::{
   ffi::{
      OsStr,
      OsString,
      c_void,
   },
   fs,
   os::windows::ffi::{
      OsStrExt as _,
      OsStringExt as _,
   },
   path::{
      Path,
      PathBuf,
   },
   ptr,
   slice,
};

#[repr(C)]
struct Guid(u32, u16, u16, [u8; 8]);

impl Guid {
   #[expect(
      clippy::cast_possible_truncation,
      reason = "splits the u128 into its fields"
   )]
   const fn new(value: u128) -> Self {
      Self(
         (value >> 96) as u32,
         (value >> 80) as u16,
         (value >> 64) as u16,
         (value as u64).to_be_bytes(),
      )
   }
}

const FOLDER_PROGRAMS: Guid = Guid::new(0xA77F_5D77_2E2B_44C3_A6A2_ABA6_0105_4A51);
const FOLDER_DESKTOP: Guid = Guid::new(0xB4BF_CC3A_DB2C_424C_B029_7FE9_9A87_C641);
const SHELL_LINK: Guid = Guid::new(0x0002_1401_0000_0000_C000_0000_0000_0046);
const ISHELL_LINK_W: Guid = Guid::new(0x0002_14F9_0000_0000_C000_0000_0000_0046);
const IPERSIST_FILE: Guid = Guid::new(0x0000_010B_0000_0000_C000_0000_0000_0046);
const IPROPERTY_STORE: Guid = Guid::new(0x886D_8EEB_8CF2_4446_8D02_CDBA_1DBD_CF99);

const APP_USER_MODEL_ID: PropertyKey = PropertyKey {
   format: Guid::new(0x9F4C_2855_9F79_4B39_A8D0_E1D4_2DE1_D5F3),
   id:     5,
};
const PHOENIX_APP_ID: &str = "com.discord.libdiscord";

const APARTMENT_THREADED: u32 = 2;
const INPROC_SERVER: u32 = 1;
const READ_WRITE: u32 = 2;
const VT_EMPTY: u16 = 0;
const VT_LPWSTR: u16 = 31;

type SetText = unsafe extern "system" fn(*mut c_void, *const u16) -> i32;

#[repr(C)]
struct Unknown {
   query_interface: unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> i32,
   _add_ref:        usize,
   release:         unsafe extern "system" fn(*mut c_void) -> u32,
}

/// `IShellLinkW`'s vtable, with the slots it does not call left as padding.
#[repr(C)]
struct ShellLink {
   _unknown:        Unknown,
   get_path:        unsafe extern "system" fn(*mut c_void, *mut u16, i32, *mut c_void, u32) -> i32,
   _ids:            [usize; 3],
   set_description: SetText,
   _working_dir:    [usize; 2],
   get_arguments:   unsafe extern "system" fn(*mut c_void, *mut u16, i32) -> i32,
   set_arguments:   SetText,
   _hotkey_show:    [usize; 5],
   set_icon:        unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32,
   _relative:       [usize; 2],
   set_path:        SetText,
}

/// `IPersistFile`'s vtable up to `Save`.
#[repr(C)]
struct PersistFile {
   _unknown: [usize; 5],
   load:     unsafe extern "system" fn(*mut c_void, *const u16, u32) -> i32,
   save:     unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32,
}

#[repr(C)]
struct PropertyKey {
   format: Guid,
   id:     u32,
}

/// The string form of `PROPVARIANT`. The union can also hold a pointer and count.
#[repr(C)]
struct PropVariant {
   kind:     u16,
   reserved: [u16; 3],
   data:     [usize; 2],
}

#[repr(C)]
struct PropertyStore {
   _unknown:  [usize; 5],
   get_value: unsafe extern "system" fn(*mut c_void, *const PropertyKey, *mut PropVariant) -> i32,
   set_value: unsafe extern "system" fn(*mut c_void, *const PropertyKey, *const PropVariant) -> i32,
   commit:    unsafe extern "system" fn(*mut c_void) -> i32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
   fn OutputDebugStringW(message: *const u16);
}

#[link(name = "ole32")]
unsafe extern "system" {
   fn CoInitializeEx(reserved: *mut c_void, model: u32) -> i32;
   fn CoCreateInstance(
      class: *const Guid,
      outer: *mut c_void,
      context: u32,
      interface: *const Guid,
      out: *mut *mut c_void,
   ) -> i32;
   fn CoTaskMemFree(ptr: *mut c_void);
   fn PropVariantClear(value: *mut PropVariant) -> i32;
}

#[link(name = "shell32")]
unsafe extern "system" {
   fn SHGetKnownFolderPath(
      folder: *const Guid,
      flags: u32,
      token: *mut c_void,
      path: *mut *mut u16,
   ) -> i32;
}

/// A COM object, released on drop. Every interface's vtable starts with
/// `IUnknown`, so `release` is always the third slot.
struct Com(*mut c_void);

impl Com {
   fn vtable<T>(&self) -> &T {
      // SAFETY: a COM object starts with a pointer to its vtable.
      unsafe { &**self.0.cast::<*const T>() }
   }

   fn query(&self, id: &Guid) -> misstep::Result<Self> {
      let mut raw = ptr::null_mut();
      // SAFETY: IUnknown's QueryInterface is the first slot of this live interface.
      check(
         unsafe { (self.vtable::<Unknown>().query_interface)(self.0, id, &raw mut raw) },
         "QueryInterface",
      )?;
      Ok(Self(raw))
   }
}

impl Drop for Com {
   fn drop(&mut self) {
      // SAFETY: the object is live and this guard holds its reference.
      unsafe { (self.vtable::<Unknown>().release)(self.0) };
   }
}

fn check(result: i32, call: &str) -> misstep::Result<()> {
   if result < 0 {
      misstep::bail!("{call} failed ({result:#x})");
   }
   Ok(())
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
   text.as_ref().encode_wide().chain([0]).collect()
}

fn warn(operation: &str, shortcut: &Path, err: &misstep::Report) {
   let message = wide(format!(
      "Sunbird warning: could not {operation} for {}: {err}\n",
      shortcut.display(),
   ));
   // SAFETY: the NUL-terminated message stays live for the call.
   unsafe { OutputDebugStringW(message.as_ptr()) };
}

/// A known folder's path, which follows a OneDrive-redirected desktop.
fn known_folder(id: &Guid) -> misstep::Result<PathBuf> {
   let mut raw = ptr::null_mut::<u16>();
   // SAFETY: `raw` receives a CoTaskMem string, freed below.
   check(
      unsafe { SHGetKnownFolderPath(id, 0, ptr::null_mut(), &raw mut raw) },
      "SHGetKnownFolderPath",
   )?;
   // SAFETY: the call succeeded, so `raw` is a NUL-terminated string.
   let path = unsafe {
      let mut len = 0;
      while *raw.add(len) != 0 {
         len += 1;
      }
      OsString::from_wide(slice::from_raw_parts(raw, len))
   };
   // SAFETY: allocated by `SHGetKnownFolderPath`.
   unsafe { CoTaskMemFree(raw.cast()) };
   Ok(path.into())
}

fn shell_link() -> misstep::Result<Com> {
   let mut raw = ptr::null_mut();
   // SAFETY: COM is initialized on this thread.
   check(
      unsafe {
         CoCreateInstance(
            &SHELL_LINK,
            ptr::null_mut(),
            INPROC_SERVER,
            &ISHELL_LINK_W,
            &raw mut raw,
         )
      },
      "CoCreateInstance",
   )?;
   Ok(Com(raw))
}

fn set_app_id(link: &Com) -> misstep::Result<bool> {
   let properties = link.query(&IPROPERTY_STORE)?;
   let store = properties.vtable::<PropertyStore>();
   let mut value = PropVariant {
      kind:     VT_EMPTY,
      reserved: [0; 3],
      data:     [0; 2],
   };
   // SAFETY: the property store writes a PROPVARIANT into the supplied buffer.
   check(
      unsafe { (store.get_value)(properties.0, &APP_USER_MODEL_ID, &raw mut value) },
      "GetValue",
   )?;
   let empty = value.kind == VT_EMPTY;
   // SAFETY: GetValue hands ownership of any allocated payload to the caller.
   unsafe { PropVariantClear(&raw mut value) };
   if !empty {
      return Ok(false);
   }
   let id = wide(PHOENIX_APP_ID);
   value.kind = VT_LPWSTR;
   value.data = [id.as_ptr() as usize, 0];
   // SAFETY: the UTF-16 buffer stays live while the property store copies it.
   unsafe {
      check(
         (store.set_value)(properties.0, &APP_USER_MODEL_ID, &raw const value),
         "SetValue",
      )?;
      check((store.commit)(properties.0), "Commit")?;
   }
   Ok(true)
}

fn save(file: &Com, shortcut: &[u16]) -> misstep::Result<()> {
   // SAFETY: a live IPersistFile and a NUL-terminated path.
   check(
      unsafe { (file.vtable::<PersistFile>().save)(file.0, shortcut.as_ptr(), 1) },
      "Save",
   )
}

fn create(
   shortcut: &Path,
   target: &Path,
   args: &str,
   description: &str,
   icon: &Path,
) -> misstep::Result<()> {
   let link = shell_link()?;
   let shell = link.vtable::<ShellLink>();
   let group_with_phoenix = args.is_empty();
   let (target, args, description, icon) =
      (wide(target), wide(args), wide(description), wide(icon));
   // SAFETY: a live `IShellLinkW` and NUL-terminated strings.
   unsafe {
      check((shell.set_path)(link.0, target.as_ptr()), "SetPath")?;
      check((shell.set_arguments)(link.0, args.as_ptr()), "SetArguments")?;
      check(
         (shell.set_description)(link.0, description.as_ptr()),
         "SetDescription",
      )?;
      check(
         (shell.set_icon)(link.0, icon.as_ptr(), 0),
         "SetIconLocation",
      )?;
   }
   if group_with_phoenix && let Err(err) = set_app_id(&link) {
      warn("set the taskbar app ID", shortcut, &err);
   }
   save(&link.query(&IPERSIST_FILE)?, &wide(shortcut))
}

/// Adds the identity to an existing standard shortcut, preserving its other properties.
fn update(shortcut: &Path, launcher: &Path) -> misstep::Result<()> {
   const BUFFER_LENGTH: u16 = 32768;
   let link = shell_link()?;
   let file = link.query(&IPERSIST_FILE)?;
   let shortcut = wide(shortcut);
   let shell = link.vtable::<ShellLink>();
   let mut path = vec![0; usize::from(BUFFER_LENGTH)];
   let mut args = vec![0; usize::from(BUFFER_LENGTH)];
   let length = i32::from(BUFFER_LENGTH);
   // SAFETY: the interfaces are live and both output buffers match the supplied lengths.
   unsafe {
      check(
         (file.vtable::<PersistFile>().load)(file.0, shortcut.as_ptr(), READ_WRITE),
         "Load",
      )?;
      check(
         (shell.get_path)(link.0, path.as_mut_ptr(), length, ptr::null_mut(), 0),
         "GetPath",
      )?;
      check((shell.get_arguments)(link.0, args.as_mut_ptr(), length), "GetArguments")?;
   }
   let path = OsString::from_wide(path.split(|&unit| unit == 0).next().unwrap_or_default());
   if args[0] == 0 && launcher.as_os_str().eq_ignore_ascii_case(&path) && set_app_id(&link)? {
      save(&file, &shortcut)?;
   }
   Ok(())
}

#[derive(Clone, Copy)]
pub enum Action {
   Install,
   Update,
   Remove,
}

/// The Start Menu and Desktop shortcuts, and a Start Menu one for access gate
/// only, for when the runtime crashes on a Discord build it doesn't know yet.
pub fn sync(local: &Path, launcher: &Path, action: Action) -> misstep::Result<()> {
   let programs = known_folder(&FOLDER_PROGRAMS)?;
   let desktop = known_folder(&FOLDER_DESKTOP)?;
   let app = local.join(r"DiscordPhoenix\app");
   let icon = crate::discord::client(&app).unwrap_or_else(|| app.join("Discord.exe"));
   sync_links(&programs, &desktop, launcher, &icon, action)
}

fn sync_links(
   programs: &Path,
   desktop: &Path,
   launcher: &Path,
   icon: &Path,
   action: Action,
) -> misstep::Result<()> {
   let links = [
      (programs.join("Sunbird.lnk"), "", "Discord with Sunbird"),
      (desktop.join("Sunbird.lnk"), "", "Discord with Sunbird"),
      (
         programs.join("Sunbird (access gate only).lnk"),
         "--no-runtime",
         "Discord past the access gate, without plugins",
      ),
   ];
   if matches!(action, Action::Remove) {
      for (lnk, ..) in &links {
         let _ = fs::remove_file(lnk);
      }
      return Ok(());
   }
   // SAFETY: the launcher's only thread, which never initializes COM another
   // way. It stays initialized until the process exits.
   check(
      unsafe { CoInitializeEx(ptr::null_mut(), APARTMENT_THREADED) },
      "CoInitializeEx",
   )?;
   for (lnk, args, description) in &links {
      if lnk.exists() {
         if args.is_empty() && let Err(err) = update(lnk, launcher) {
            warn("migrate the shortcut", lnk, &err);
         }
      } else if matches!(action, Action::Install) {
         create(lnk, launcher, args, description, icon)?;
      }
   }
   Ok(())
}

#[cfg(test)]
mod tests {
   use super::*;

   fn open(path: &Path) -> Com {
      let link = shell_link().unwrap();
      let file = link.query(&IPERSIST_FILE).unwrap();
      // SAFETY: the file interface is live and the path is NUL-terminated.
      check(
         unsafe { (file.vtable::<PersistFile>().load)(file.0, wide(path).as_ptr(), 0) },
         "Load",
      )
      .unwrap();
      link
   }

   fn app_id(path: &Path) -> Option<OsString> {
      let store = open(path).query(&IPROPERTY_STORE).unwrap();
      let mut value = PropVariant {
         kind:     VT_EMPTY,
         reserved: [0; 3],
         data:     [0; 2],
      };
      // SAFETY: the live property store initializes the supplied PROPVARIANT.
      check(
         unsafe {
            (store.vtable::<PropertyStore>().get_value)(
               store.0,
               &APP_USER_MODEL_ID,
               &raw mut value,
            )
         },
         "GetValue",
      )
      .unwrap();
      let id = if value.kind == VT_LPWSTR {
         let raw = value.data[0] as *const u16;
         // SAFETY: VT_LPWSTR carries a NUL-terminated string until PropVariantClear.
         let mut len = 0;
         unsafe {
            while *raw.add(len) != 0 {
               len += 1;
            }
            Some(OsString::from_wide(slice::from_raw_parts(raw, len)))
         }
      } else {
         assert_eq!(value.kind, VT_EMPTY);
         None
      };
      // SAFETY: GetValue transfers ownership of any allocated payload.
      unsafe { PropVariantClear(&raw mut value) };
      id
   }

   #[test]
   fn installs_and_updates_shortcuts() {
      let root = std::env::temp_dir().join(format!("sunbird-shortcuts-{}", std::process::id()));
      let programs = root.join("Programs");
      let desktop = root.join("Desktop");
      fs::create_dir_all(&programs).unwrap();
      fs::create_dir_all(&desktop).unwrap();
      let launcher = std::env::current_exe().unwrap();
      let menu_link = programs.join("Sunbird.lnk");
      let desktop_link = desktop.join("Sunbird.lnk");
      let fallback = programs.join("Sunbird (access gate only).lnk");
      let expected = Some(OsString::from(PHOENIX_APP_ID));

      sync_links(&programs, &desktop, &launcher, &launcher, Action::Install).unwrap();
      assert_eq!(app_id(&menu_link), expected);
      assert_eq!(app_id(&desktop_link), expected);
      let link = open(&fallback);
      let mut args = [0; 32];
      // SAFETY: the shell link is live and the buffer holds 32 UTF-16 units.
      check(
         unsafe { (link.vtable::<ShellLink>().get_arguments)(link.0, args.as_mut_ptr(), 32) },
         "GetArguments",
      )
      .unwrap();
      assert_eq!(&args[..wide("--no-runtime").len()], wide("--no-runtime"));
      assert_eq!(app_id(&fallback), None);

      fs::remove_file(&desktop_link).unwrap();
      create(&desktop_link, &launcher, "--custom", "Custom shortcut", &launcher).unwrap();
      sync_links(&programs, &desktop, &launcher, &launcher, Action::Update).unwrap();
      assert_eq!(app_id(&desktop_link), None);

      // Simulate an old installer link and a desktop shortcut the user deleted.
      fs::remove_file(&menu_link).unwrap();
      fs::remove_file(&desktop_link).unwrap();
      let link = shell_link().unwrap();
      // SAFETY: the shell link is live and the path is NUL-terminated.
      check(
         unsafe { (link.vtable::<ShellLink>().set_path)(link.0, wide(&launcher).as_ptr()) },
         "SetPath",
      )
      .unwrap();
      save(&link.query(&IPERSIST_FILE).unwrap(), &wide(&menu_link)).unwrap();
      drop(link);
      assert_eq!(app_id(&menu_link), None);
      sync_links(&programs, &desktop, &launcher, &launcher, Action::Update).unwrap();
      assert_eq!(app_id(&menu_link), expected);
      assert!(!desktop_link.exists());
      assert_eq!(app_id(&fallback), None);

      sync_links(&programs, &desktop, &launcher, &launcher, Action::Remove).unwrap();
      fs::remove_dir(programs).unwrap();
      fs::remove_dir(desktop).unwrap();
      fs::remove_dir(root).unwrap();
   }
}
