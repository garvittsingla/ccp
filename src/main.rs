
use std::process::Command;
use std::path::Path;
use std::env;
use std::fs::{self, File};
use std::path::PathBuf;
use std::io::{self, Write, Read};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = env::args().collect();

    // Save credentials when `ccp set` is used.
    if args.len() > 1 && args[1] == "set" {
        let mut username = String::new();

        print!("Username: ");
        io::stdout().flush()?;
        io::stdin().read_line(&mut username)?;

        let username = username.trim();

        let password = rpassword::prompt_password("Password: ")?;

        if username.is_empty() || password.is_empty() {
            println!("Username and password cannot be empty.");
            return Ok(());
        }

        let mut file = create_path()?;

        // Store credentials as raw text: username on line 1, password on line 2.
        writeln!(file, "{}", username)?;
        writeln!(file, "{}", password)?;

        println!("Credentials saved successfully.");
        return Ok(());
    }

    // No arguments: load saved credentials and authenticate.
    if args.len() == 1 {
        let (username, password) = match load_credentials()? {
            Some(creds) => creds,
            None => return Ok(()),
        };

        authenticate_once(&username, &password)?;
        return Ok(());
    }

    if args.len() > 1 && args[1] == "watch" {
        let interval_secs = parse_interval_arg(&args).unwrap_or(30);

        let (username, password) = match load_credentials()? {
            Some(creds) => creds,
            None => return Ok(()),
        };

        println!(
            "Watching connectivity every {}s. Press Ctrl+C to stop.",
            interval_secs
        );

        let mut was_connected = false;
        loop {
            match check_login_status(CONNECTIVITY_URL) {
                Ok(ConnectionStatus::AlreadyConnected) => {
                    if !was_connected {
                        println!("Already connected.");
                        was_connected = true;
                    }
                }
                Ok(ConnectionStatus::PortalRedirect(redirect_url)) => {
                    was_connected = false;
                    println!("Portal detected: {}", redirect_url);
                    if let Err(e) = login_portal(&redirect_url, &username, &password) {
                        eprintln!("Login error: {}", e);
                    }
                }
                Ok(ConnectionStatus::Unknown(status)) => {
                    was_connected = false;
                    println!("Unknown connectivity state (HTTP {}).", status);
                }
                Err(e) => {
                    was_connected = false;
                    eprintln!("Error: {}", e);
                }
            }

            tokio::time::sleep(std::time::Duration::from_secs(interval_secs)).await;
        }
    }

    if args.len() > 1 && args[1] == "status" {
        match check_login_status(CONNECTIVITY_URL) {
            Ok(ConnectionStatus::AlreadyConnected) => {
                println!("Already connected.");
            }
            Ok(ConnectionStatus::PortalRedirect(redirect_url)) => {
                println!("Captive portal detected: {}", redirect_url);
            }
            Ok(ConnectionStatus::Unknown(status)) => {
                println!("Unknown connectivity state (HTTP {}).", status);
            }
            Err(e) => {
                println!("Error: {}", e);
            }
        }

        return Ok(());
    }

    if args.len() > 1 && args[1] == "dns" {
        let preset = args.get(2).map(|s| s.as_str()).unwrap_or("cloudflare");
        configure_dns(preset)?;
        return Ok(());
    }

    if args.len() > 1 && (args[1] == "--version" || args[1] == "-V") {
        println!("ccp {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    println!("Usage:");
    println!("  ccp                             Authenticate using saved credentials");
    println!("  ccp set                         Save username and password");
    println!("  ccp status                      Check internet / captive portal status");
    println!("  ccp watch [--interval <secs>]   Auto-reconnect on captive portal");
    println!("  ccp dns [cloudflare|quad9|auto] Set Windows DNS (default: cloudflare 1.1.1.1)");
    println!("  ccp --version                   Print version information");
    println!("  ccp --help                      Show this help message");

    Ok(())
}

const CONNECTIVITY_URL: &str = "http://connectivitycheck.gstatic.com/generate_204";

fn load_credentials() -> Result<Option<(String, String)>, Box<dyn std::error::Error>> {
    let path = credentials_path();

    if !Path::new(&path).exists() {
        println!("Credentials not found. Run `ccp set` first.");
        return Ok(None);
    }

    let mut file = File::open(&path)?;
    let mut contents = String::new();
    file.read_to_string(&mut contents)?;

    let mut lines = contents.lines();
    let username = lines.next().unwrap_or("").trim().to_string();
    let password = lines.next().unwrap_or("").trim().to_string();

    if username.is_empty() || password.is_empty() {
        println!("Username or password missing in credentials file.");
        return Ok(None);
    }

    Ok(Some((username, password)))
}

fn authenticate_once(
    username: &str,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    match check_login_status(CONNECTIVITY_URL) {
        Ok(ConnectionStatus::AlreadyConnected) => {
            println!("Already connected.");
        }
        Ok(ConnectionStatus::PortalRedirect(redirect_url)) => {
            println!("Portal URL: {}", redirect_url);
            login_portal(&redirect_url, username, password)?;
        }
        Ok(ConnectionStatus::Unknown(status)) => {
            println!("No redirect URL found (HTTP {}). You may already be connected.", status);
        }
        Err(e) => {
            println!("Error: {}", e);
        }
    }

    Ok(())
}

fn parse_interval_arg(args: &[String]) -> Option<u64> {
    args.windows(2)
        .find(|w| w[0] == "--interval")
        .and_then(|w| w[1].parse::<u64>().ok())
        .filter(|&secs| secs > 0)
}

fn login_portal(
    redirect_url: &str,
    username: &str,
    password: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(std::time::Duration::from_secs(15))
        .build();

    let result = agent.post(redirect_url).send_form(&[
        ("inputStr", ""),
        ("escapeUser", username),
        ("preauthid", ""),
        ("user", username),
        ("passwd", password),
        ("ok", "Login"),
    ]);

    let (http_status, body) = match result {
        Ok(resp) => (resp.status(), resp.into_string().unwrap_or_default()),
        Err(ureq::Error::Status(code, resp)) => (code, resp.into_string().unwrap_or_default()),
        Err(e) => return Err(format!("Login request failed: {}", e).into()),
    };

    println!("HTTP Status: {}", http_status);

    let body_lower = body.to_lowercase();

    // Captive portals often return HTTP 200 even when login fails.
    let failure_messages = [
        "invalid username",
        "invalid password",
        "incorrect password",
        "authentication failed",
        "login failed",
        "wrong password",
        "invalid credentials",
    ];

    if failure_messages.iter().any(|message| body_lower.contains(message)) {
        println!("Authentication failed. Check your username and password.");
        return Ok(());
    }

    match http_status {
        200 | 301 | 302 | 303 => {
            println!("Login request completed.");
            println!("Check your internet connection to confirm authentication.");
        }
        _ => {
            println!("Unexpected response from captive portal.");
        }
    }

    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum ConnectionStatus {
    AlreadyConnected,
    PortalRedirect(String),
    Unknown(String),
}

fn check_login_status(url: &str) -> Result<ConnectionStatus, Box<dyn std::error::Error>> {
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(std::time::Duration::from_secs(10))
        .build();

    match agent.get(url).call() {
        Ok(resp) => {
            if resp.status() == 204 {
                Ok(ConnectionStatus::AlreadyConnected)
            } else if let Some(loc) = resp.header("location") {
                Ok(ConnectionStatus::PortalRedirect(loc.to_string()))
            } else {
                Ok(ConnectionStatus::Unknown(resp.status().to_string()))
            }
        }
        Err(ureq::Error::Status(code, resp)) => {
            if let Some(loc) = resp.header("location") {
                Ok(ConnectionStatus::PortalRedirect(loc.to_string()))
            } else {
                Ok(ConnectionStatus::Unknown(code.to_string()))
            }
        }
        Err(e) => Err(format!("Connectivity check failed: {}", e).into()),
    }
}

fn configure_dns(preset: &str) -> Result<(), Box<dyn std::error::Error>> {
    if !cfg!(windows) {
        println!("`ccp dns` is currently supported on Windows only.");
        return Ok(());
    }

    let ps_cmd = match preset {
        "cloudflare" | "1.1.1.1" => {
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Set-DnsClientServerAddress -ServerAddresses ('1.1.1.1','1.0.0.1')"
        }
        "quad9" | "9.9.9.9" => {
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Set-DnsClientServerAddress -ServerAddresses ('9.9.9.9','149.112.112.112')"
        }
        "auto" | "dhcp" | "reset" => {
            "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Set-DnsClientServerAddress -ResetServerAddresses"
        }
        _ => {
            println!("Unknown DNS preset '{}'. Use: cloudflare, quad9, or auto.", preset);
            return Ok(());
        }
    };

    let output = Command::new("powershell")
        .args(["-NoProfile", "-Command", ps_cmd])
        .output()?;

    if output.status.success() {
        println!("DNS updated ({}) on active network adapters.", preset);
    } else {
        let err = String::from_utf8_lossy(&output.stderr);
        eprintln!("Failed to update DNS (try running as Administrator): {}", err.trim());
    }

    Ok(())
}

fn home_dir() -> String {
    env::var("HOME")
        .or_else(|_| env::var("USERPROFILE"))
        .expect("Neither HOME nor USERPROFILE environment variable is set")
}

fn credentials_path_from_home(home: &str) -> PathBuf {
    let mut path = PathBuf::from(home);
    path.push(".config");
    path.push("ccp");
    path.push("credentials.txt");

    path
}

fn credentials_path() -> PathBuf {
    credentials_path_from_home(&home_dir())
}

fn create_path() -> std::io::Result<File> {
    let path = credentials_path();

    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }

    File::create(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credentials_path_from_home() {
        let path = credentials_path_from_home("C:\\Users\\Shiva");
        assert!(path.ends_with(Path::new(".config").join("ccp").join("credentials.txt")));
    }

    #[test]
    fn test_parse_interval_arg() {
        let args = vec!["ccp".into(), "watch".into(), "--interval".into(), "15".into()];
        assert_eq!(parse_interval_arg(&args), Some(15));
    }
}
