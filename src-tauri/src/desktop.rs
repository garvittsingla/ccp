use super::{Account, Reply};
use keyring::{Entry, Error};
use reqwest::{header, redirect, Client};
use std::time::Duration;
use tauri::AppHandle;

pub(super) struct Session(Client);

impl Session {
    pub async fn new(_: &AppHandle) -> Result<Self, String> {
        Client::builder()
            .redirect(redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .no_proxy()
            .build()
            .map(Self)
            .map_err(|_| "Could not initialize networking.".into())
    }
    pub async fn request(&self, url: &str, form: Option<String>) -> Result<Reply, String> {
        let is_login = form.is_some();
        let request = match form {
            Some(body) => self
                .0
                .post(url)
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(body),
            None => self.0.get(url).header(header::CACHE_CONTROL, "no-cache"),
        };
        let mut reply = request.send().await.map_err(|_| {
            "The Wi-Fi request failed. Check the network and the portal certificate."
        })?;
        let status = reply.status().as_u16();
        let location = reply
            .headers()
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = if is_login {
            // Read the portal's error message without buffering an unlimited response.
            const LIMIT: usize = 64 * 1024;
            let mut body = Vec::new();
            while body.len() < LIMIT {
                let Some(chunk) = reply
                    .chunk()
                    .await
                    .map_err(|_| "Could not read the portal response.")?
                else {
                    break;
                };
                body.extend_from_slice(&chunk[..chunk.len().min(LIMIT - body.len())]);
            }
            Some(String::from_utf8_lossy(&body).into_owned())
        } else {
            None
        };
        Ok(Reply {
            status,
            location,
            body,
        })
    }
}

fn entry() -> Result<Entry, String> {
    Entry::new("app.ccp.portal", "campus-login")
        .map_err(|_| "Device credential storage is unavailable.".into())
}

pub async fn read(_: &AppHandle) -> Result<Option<Account>, String> {
    match entry()?.get_password() {
        Ok(s) => serde_json::from_str(&s)
            .map(Some)
            .map_err(|_| "Could not read the saved login.".into()),
        Err(Error::NoEntry) => Ok(None),
        Err(_) => Err("Unlock your device credential store to use the saved login.".into()),
    }
}

pub async fn write(_: &AppHandle, account: &Account) -> Result<(), String> {
    entry()?
        .set_password(&serde_json::to_string(account).map_err(|_| "Could not encode login.")?)
        .map_err(|_| "Could not save the login.".into())
}
