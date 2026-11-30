use super::{Account, Reply};
use serde::Deserialize;
use serde_json::{json, Value};
use tauri::{
    plugin::{Builder, PluginHandle, TauriPlugin},
    AppHandle, Manager, Wry,
};

pub fn plugin() -> TauriPlugin<Wry> {
    Builder::new("campus")
        .setup(|app, api| {
            app.manage(api.register_android_plugin("app.ccp.portal", "CampusPlugin")?);
            Ok(())
        })
        .build()
}

async fn call<T: serde::de::DeserializeOwned>(
    app: &AppHandle,
    command: &str,
    args: Value,
) -> Result<T, String> {
    app.state::<PluginHandle<Wry>>()
        .run_mobile_plugin_async(command, args)
        .await
        .map_err(|e| e.to_string())
}

pub struct Session {
    app: AppHandle,
    network: String,
}

impl Session {
    pub async fn new(app: &AppHandle) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct Wifi {
            network: String,
        }
        let wifi: Wifi = call(app, "wifi", json!({})).await?;
        Ok(Self {
            app: app.clone(),
            network: wifi.network,
        })
    }

    pub async fn request(&self, url: &str, form: Option<String>) -> Result<Reply, String> {
        call(
            &self.app,
            "request",
            json!({ "network": self.network, "url": url, "form": form }),
        )
        .await
    }
}

pub async fn read(app: &AppHandle) -> Result<Option<Account>, String> {
    #[derive(Deserialize)]
    struct Stored {
        account: Option<Account>,
    }
    Ok(call::<Stored>(app, "read", json!({})).await?.account)
}

pub async fn write(app: &AppHandle, account: &Account) -> Result<(), String> {
    call(app, "write", json!({ "account": account })).await
}
