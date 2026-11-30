# ccp

While going from hostel to college and from college to hostel, there's always problem with my laptop connecting to wifi and opening captative portal, this is the same experienced by my fellow classmates and hostelmates.

So i thought why not fixing it with a simple cli tool which just saves your login details and automatically connect you with wifi and authenticate your captative portal.

## Installation

### Tauri app

Enter your campus username and password once and select **Save login**. Connect to the campus Wi-Fi and tap **Log in** whenever you need to sign in. **Change saved login** lets you replace the credentials.

The app uses the connectivity check and form fields from the CLI. It reads the portal URL from the response's `Location` header. The portal must use HTTPS with a certificate the device trusts.

Run `npm ci` after installing the [Tauri prerequisites](https://v2.tauri.app/start/prerequisites/). Use `npm run tauri -- dev` to run on desktop or `npm run tauri -- build` to package the desktop app.

For an Android test APK, install the SDK and NDK and add the ARM64 Rust target with `rustup target add aarch64-linux-android`. Set `ANDROID_HOME` and `NDK_HOME` and run `npm run tauri -- android build --debug --apk --target aarch64`. The APK appears under `src-tauri/gen/android/app/build/outputs/apk/`. The **Build ccp** GitHub Actions workflow also produces an APK and desktop installers.

### Command-line app

Install in one command using `curl`:

```bash
curl -fsSL https://raw.githubusercontent.com/garvittsingla/ccp/main/install.sh | bash
```

> Works seamlessly on **macOS** (Apple Silicon & Intel), **Linux**, and **WSL**.

## Usage

### 1. Set Credentials

Save your captive portal username and password:

```bash
ccp set
```

### 2. Authenticate

Run `ccp` anytime you connect to Wi-Fi:

```bash
ccp
```
