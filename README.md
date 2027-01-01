# CipherKeeper

**Every secret sealed. Only you hold the key.**

Keep a password on this device alone, or sync it end-to-end encrypted across all of yours. Either way, nobody
else can read it, not even the server.

> Early development (Phase 2 in progress). The `ck` command-line tool works on a local vault. The desktop app can
> create and unlock a vault, list, search, add, edit and delete its items, copy secrets, and lock itself when you're
> away. Don't store real passwords in it.

## How your passwords are protected

**Your master password doesn't lock your passwords. It opens a safe, and inside the safe are the keys that do.**

- **The master password is the combination to a safe.** It exists only in your head. CipherKeeper never writes it
  down, on your device or anywhere else.
- **The safe holds keys, not passwords.** Those keys lock your items.

### On your laptop

- When you create a vault, CipherKeeper makes a brand-new random key (the **Local Vault Key**). Every item you save
  is locked with it. The key goes into the safe, and the safe is stored in the vault file.
- When you unlock, you enter the combination, the safe opens, and CipherKeeper uses the key inside to open items as
  you view them.
- If you enter the wrong combination, the safe stays shut. That's how CipherKeeper knows the password is wrong,
  without ever keeping a copy of it.
- **Changing your master password only changes the safe's combination.** The key inside stays the same, so none of
  your items have to be locked again. That's why it's instant.

### On your phone too

The phone gets its own vault, its own safe and its own brand-new key. You use the same combination on both, but the
keys inside are different. The laptop's key never leaves the laptop, so local items stay on the device that saved
them.

## Building

Dependencies (libsodium, SQLite, Catch2, Qt) come from **vcpkg** and are downloaded and compiled on the first
configure. You only install the toolchain and vcpkg itself.

### Windows

1. Install Visual Studio 2022 with the "Desktop development with C++" workload. It includes CMake and Ninja.
2. Get vcpkg:

```bash
git clone https://github.com/microsoft/vcpkg.git C:/dev/vcpkg
```

```bash
C:/dev/vcpkg/bootstrap-vcpkg.bat -disableMetrics
```

3. Set the `VCPKG_ROOT` environment variable to `C:\dev\vcpkg`.
4. Run the build commands below from a Visual Studio **x64** Native Tools prompt.

### Linux (Debian, Ubuntu, Raspberry Pi OS)

1. Install a compiler, CMake, Ninja, git, the tools vcpkg needs to download and unpack packages, and the autotools
   it uses to build libsodium:

```bash
sudo apt update
```

```bash
sudo apt install build-essential cmake ninja-build git curl zip unzip tar pkg-config autoconf autoconf-archive automake libtool
```

   You need GCC 11 or newer and CMake 3.25 or newer. Check with `g++ --version` and `cmake --version`. Debian 12+,
   Ubuntu 24.04+ and current Raspberry Pi OS have both. On Ubuntu 22.04 the packaged CMake (3.22) is too old: get a
   newer one from [Kitware's APT repository](https://apt.kitware.com/) or `sudo snap install cmake --classic`.

2. Optional, to check your code the way CI does (formatting and clang-tidy):

```bash
sudo apt install clang-format clang-tidy
```

3. Optional, only for the `gui-debug` and `gui-asan` presets (Qt needs the X11 and OpenGL headers):

```bash
sudo apt install '^libxcb.*-dev' libx11-xcb-dev libglu1-mesa-dev libxrender-dev libxi-dev libxkbcommon-dev libxkbcommon-x11-dev libegl1-mesa-dev python3
```

4. Get vcpkg:

```bash
git clone https://github.com/microsoft/vcpkg.git ~/vcpkg
```

```bash
~/vcpkg/bootstrap-vcpkg.sh -disableMetrics
```

5. Point `VCPKG_ROOT` at it, in your shell profile so it survives new terminals:

```bash
echo 'export VCPKG_ROOT="$HOME/vcpkg"' >> ~/.bashrc
```

   **On ARM (Raspberry Pi, other aarch64 boards)**, vcpkg has no prebuilt CMake or Ninja to download and stops
   unless you tell it to use the ones you installed with apt:

```bash
echo 'export VCPKG_FORCE_SYSTEM_BINARIES=1' >> ~/.bashrc
```

   Then open a new terminal (or run `source ~/.bashrc`) and check that `echo $VCPKG_ROOT` prints the path.

6. Run the build commands below from the repository folder.

### Build, test and run

Run these in order. Each one needs the one before it to have run at least once.

**1. Configure.** Sets up `build/debug/` and installs the dependencies through vcpkg. You only need it the first
time, or after changing `CMakeLists.txt`, `CMakePresets.json` or `vcpkg.json`. The first run builds every dependency
from source, which takes several minutes (much longer on a Raspberry Pi). Later runs reuse them.

```bash
cmake --preset debug
```

**2. Build.** Compiles the core library, the `ck` CLI and the tests. Run it again after every code change. It only
recompiles what changed.

```bash
cmake --build --preset debug
```

**3. Test (optional).** Runs the test suite and shows the output of any test that fails. Skip it if you only want
to use the CLI.

```bash
ctest --preset debug
```

**4. Run.** The CLI ends up at `build/debug/cli/ck`. For example, this creates a vault (see
[Using the CLI](#using-the-cli)):

```bash
./build/debug/cli/ck init
```

To use another preset from the table below, put its name in place of `debug` in all three commands.

**Using the Visual Studio IDE instead.** Open the repository folder (**File > Open > Folder**), pick a preset such as
`debug` in the toolbar's configure preset dropdown, wait for "CMake generation finished" in the Output window, then use
**Build > Build All**. The Startup Item dropdown only lists programs from a preset that configured successfully.

| Preset | What it builds |
|---|---|
| `debug` / `release` | Core library, `ck` CLI and tests |
| `asan` | Debug with AddressSanitizer (plus UBSan on GCC/Clang) |
| `gui-debug` | Also the Qt 6 desktop app. The first configure compiles Qt through vcpkg, which takes a long time. |
| `gui-asan` | `asan` plus the Qt 6 desktop app (what the Linux CI job builds). |

Add `-DCK_CLANG_TIDY=ON` to the configure step to run clang-tidy. Formatting follows `.clang-format`.

## Using the CLI

```
ck [--vault PATH] <command> [arguments]
```

| Command | What it does |
|---|---|
| `init` | Create a new vault (missing parent folders are created) |
| `unlock` | Enter the master password once, then type commands at a `ck>` prompt until `lock`, `exit` or `quit` |
| `add <type>` | Add an item. Types: `login`, `note`, `card`, `identity` |
| `list [--type TYPE] [query]` | Show the short ID, type and title of matching items, sorted by title |
| `get [--show] [--field NAME] <query>` | Show an item. Secret fields are masked unless you pass `--show` |
| `edit <query>` | Change an item field by field. An empty answer keeps a field, `-` clears it |
| `rm [--yes] <query>` | Delete an item, asking first unless you pass `--yes` |
| `change-master` | Change the master password (asks for the current one, even inside `unlock`) |
| `gen [options]` | Print a new random password or passphrase. Needs no vault and no master password |
| `help`, `version` | Show usage or the version |

A first run looks like this:

```bash
ck init
```

```bash
ck add login
```

```bash
ck list
```

```bash
ck get --show bank
```

- **Passwords are always typed, never passed as arguments**, since arguments end up in shell history. The master
  password, item passwords, TOTP secrets, card numbers, security codes and hidden custom fields are read without
  echo. Every other field is asked for one prompt at a time.
- **The master password is asked for when a command needs it**, with three tries. Use `ck unlock` to enter it once
  and run several commands. `init` and `unlock` aren't available inside an unlock session.
- **A query picks one item**, ignoring case. An ID prefix of at least 4 characters wins first, then an exact title,
  then a title that contains the query. It must match exactly one item. Quote titles with spaces at the `ck>`
  prompt (`get "My Bank"`).
- **`get --field NAME`** prints only that field's value (URLs and tags one per line). NAME is a custom field's name
  or one of `title`, `notes`, `category`, `tags`, `username`, `password`, `urls`, `totp_secret`, `cardholder_name`,
  `brand`, `number`, `expiry`, `security_code`, `first_name`, `middle_name`, `last_name`, `company`, `email`,
  `phone`, `address_line1`, `address_line2`, `city`, `region`, `postal_code`, `country`.
- **`ck gen`** prints one password and nothing else, so you can copy it or pipe it. With no options it's 20
  characters with lowercase and uppercase letters, digits and symbols, at least one of each.
  - `--length N` sets the length (1 to 1024).
  - `--no-lower`, `--no-upper`, `--no-digits` and `--no-symbols` leave out a kind of character.
  - `--no-ambiguous` leaves out look-alikes (`I l 1 O 0 |`).
  - `--words N` prints a passphrase of N words (4 to 20) from the EFF wordlist, separated by spaces. It can't be
    combined with the other options.

  A bad option or an impossible setting (for example every kind turned off) exits with `2`.

  ```bash
  ck gen --length 32 --no-symbols
  ```

  ```bash
  ck gen --words 6
  ```

**Where the vault lives.** `--vault PATH` if given, else `$CK_VAULT`, else `vault.ckvault` in your user data
folder: `%LOCALAPPDATA%\CipherKeeper` on Windows, `~/Library/Application Support/CipherKeeper` on macOS and
`$XDG_DATA_HOME/cipherkeeper` (default `~/.local/share/cipherkeeper`) on Linux.

**Exit codes:** `0` success, `1` the command failed (no such item, cancelled input, vault error), `2` bad command
line, `3` wrong master password three times.

## Using the desktop app

Build with the `gui-debug` preset and run `build/gui-debug/gui/CipherKeeper` (`CipherKeeper.exe` on Windows).

- **It opens the same vault as `ck`**: `$CK_VAULT`, else `vault.ckvault` in your user data folder (see above).
  **Choose file…** picks another vault file, existing or new.
- **No vault yet:** type a master password twice and press **Create vault**. Missing folders are created.
- **A vault exists:** type the master password and press **Unlock** or Enter. A wrong password shows an error and
  you can try again. Unlocking takes about a second while the key is derived.
- **Your items** are listed by title and type, A to Z. Type in the search box to narrow the list: it matches any part
  of a title and ignores upper and lower case for A–Z, like `ck list`. Items that are damaged or come from a newer
  version are left out, and a line says how many.
- **Add** makes a new login, note, card or identity. To open an item, double-click it or select it and press Enter.
  Change what you like, including custom fields, and press **Save**. Every item needs a title.
- **Secrets stay hidden.** Passwords, TOTP secrets, card numbers, security codes and hidden custom fields are masked
  until you press **Show**. To replace a saved one, just type the new value. To delete it, press **Show** and clear the
  box.
- **Copy** puts a secret on the clipboard without showing it and clears it after 30 seconds, unless you've copied
  something else by then. Ctrl+C in a secret box you've pressed **Show** on works the same way. **Lock** and closing the
  app clear it straight away. Clipboard history (Win+V on Windows, Klipper on KDE) is asked not to keep it, but other
  history tools might. On Linux, selecting shown text with the mouse also puts it on the separate middle-click
  clipboard, which isn't cleared.
- **Delete** asks first, and so does **Cancel** or closing the window if you have unsaved changes. If `ck` changes an
  item while it's open in the app, the last save wins.
- **Lock** closes the vault and forgets its keys and the listed titles.
- **It also locks by itself** after 5 minutes without a key press, click, scroll or mouse move in the app (using other
  programs doesn't count), when you lock the computer, and when the computer goes to sleep. Changes you haven't saved
  are lost, and the unlock screen says so. On Linux, locking with the computer needs a lock screen that announces itself
  (GNOME and KDE do) or `loginctl lock-session`. If the computer falls asleep before the app has locked, it locks on
  waking.
- The password boxes are emptied after every try, right or wrong, and what you typed is moved into locked memory
  straight away. A vault created in the app opens with `ck`, and the other way round.

## Layout

```
core/      libcipherkeeper: crypto, vault, item model, password generator, sync client (no Qt, no UI)
  data/    the EFF large wordlist used for passphrases
cli/       command-line front end (ck)
gui/       Qt 6 desktop app
server/    sync server (Phase 3)
tests/     Catch2 tests
```

## Credits

Passphrases use the [EFF large wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation, licensed
under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/). `core/data/eff_large_wordlist.txt` is EFF's
file, unchanged; `core/src/generator/eff_large_wordlist.cpp` holds the same words as a C++ table.
