use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use url::Url;

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
use android as platform;
#[cfg(not(target_os = "android"))]
mod desktop;
#[cfg(not(target_os = "android"))]
use desktop as platform;

const PROBE: &str = "http://connectivitycheck.gstatic.com/generate_204";

#[derive(Serialize, Deserialize)]
struct Account {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct Reply {
    status: u16,
    location: Option<String>,
    body: Option<String>,
}

fn portal_target(location: &str) -> Result<Url, String> {
    let target =
        Url::parse(location.trim()).map_err(|_| "The Wi-Fi returned an invalid portal link.")?;
    if target.scheme() != "https" || target.host().is_none() {
        return Err("The portal must use HTTPS to receive your password.".into());
    }
    if !target.username().is_empty() || target.password().is_some() {
        return Err("The Wi-Fi returned an invalid portal link.".into());
    }
    Ok(target)
}

fn login_form(account: &Account) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs([
            ("inputStr", ""),
            ("escapeUser", &account.username),
            ("preauthid", ""),
            ("user", &account.username),
            ("passwd", &account.password),
            ("ok", "Login"),
        ])
        .finish()
}

fn login_result(reply: Reply) -> Result<&'static str, String> {
    let body = reply.body.unwrap_or_default().to_lowercase();
    let rejected = [
        "invalid username",
        "invalid password",
        "incorrect password",
        "authentication failed",
        "login failed",
        "wrong password",
        "invalid credentials",
    ];
    if rejected.iter().any(|message| body.contains(message)) {
        return Err("Authentication failed. Check your username and password.".into());
    }
    match reply.status {
        200 | 301 | 302 | 303 => Ok("Login request completed. Check your internet connection."),
        status => Err(format!(
            "Unexpected response from captive portal (HTTP {status})."
        )),
    }
}

#[tauri::command]
async fn saved_username(app: AppHandle) -> Result<Option<String>, String> {
    Ok(platform::read(&app).await?.map(|account| account.username))
}

#[tauri::command]
async fn save_login(app: AppHandle, username: String, password: String) -> Result<String, String> {
    let username = username.trim().to_owned();
    let password = password.trim().to_owned();
    if username.is_empty() || password.is_empty() {
        return Err("Username and password cannot be empty.".into());
    }
    platform::write(
        &app,
        &Account {
            username: username.clone(),
            password,
        },
    )
    .await?;
    Ok(username)
}

#[tauri::command]
async fn login(app: AppHandle) -> Result<&'static str, String> {
    let account = platform::read(&app)
        .await?
        .ok_or("Save your username and password first.")?;
    let session = platform::Session::new(&app).await?;
    let probe = session.request(PROBE, None).await?;
    match probe.location {
        Some(location) => {
            let target = portal_target(&location)?;
            login_result(
                session
                    .request(target.as_str(), Some(login_form(&account)))
                    .await?,
            )
        }
        None if probe.status == 204 => Ok("Already connected."),
        None => Err("No portal link found. You may already be connected.".into()),
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    #[cfg(target_os = "android")]
    let builder = builder.plugin(android::plugin());
    builder
        .invoke_handler(tauri::generate_handler![saved_username, save_login, login])
        .run(tauri::generate_context!())
        .expect("could not start ccp");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovered_link_preserves_port_path_and_query() {
        let location = "https://wifi.example:8443/login?session=abc";
        assert_eq!(portal_target(location).unwrap().as_str(), location);
        assert!(portal_target("http://wifi.example/login").is_err());
    }

    #[test]
    fn form_matches_cli_fields_and_round_trips_special_characters() {
        let account = Account {
            username: "a+b@example.edu".into(),
            password: "a & b=1".into(),
        };
        let body = login_form(&account);
        let fields: Vec<_> = url::form_urlencoded::parse(body.as_bytes()).collect();
        assert_eq!(
            fields,
            [
                ("inputStr".into(), "".into()),
                ("escapeUser".into(), account.username.as_str().into()),
                ("preauthid".into(), "".into()),
                ("user".into(), account.username.as_str().into()),
                ("passwd".into(), account.password.as_str().into()),
                ("ok".into(), "Login".into()),
            ]
        );
    }

    #[test]
    fn http_200_can_still_mean_authentication_failed() {
        let result = login_result(Reply {
            status: 200,
            location: None,
            body: Some("Invalid Password".into()),
        });
        assert!(result.unwrap_err().contains("Authentication failed"));
    }
}
