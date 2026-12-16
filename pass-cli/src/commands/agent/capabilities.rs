/*
 *  Copyright (c) 2026 Proton AG
 *  This file is part of Proton AG and Proton Pass.
 *
 *  Proton Pass is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  Proton Pass is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with Proton Pass.  If not, see <https://www.gnu.org/licenses/>.
 *
 */

//! [agentic-access] `agent capabilities`: a single read-only call an agent token
//! can make to discover *what it is allowed to do* — its role on each vault it can
//! reach, the derived permissions, and (optionally) item and field *names* so the
//! agent can build `pass://` references without ever printing a secret value.
//!
//! Only names and metadata are emitted here; no field value is ever serialized.

use crate::commands::OutputFormat;
use crate::helpers::CliPassClient as PassClient;
use anyhow::{Context, Result};
use pass::domain::{ItemContent, PermissionFlag, ShareId};

#[derive(serde::Serialize)]
struct Capabilities {
    agent_session: bool,
    identity: String,
    vault_count: usize,
    vaults: Vec<VaultCap>,
}

#[derive(serde::Serialize)]
struct VaultCap {
    share_id: String,
    name: String,
    role: String,
    can_read: bool,
    can_create: bool,
    can_update: bool,
    can_trash: bool,
    can_delete: bool,
    can_admin: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    items: Option<Vec<ItemCap>>,
}

#[derive(serde::Serialize)]
struct ItemCap {
    item_id: String,
    uri: String,
    title: String,
    item_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    fields: Option<Vec<String>>,
}

fn item_type_str(content: &ItemContent) -> &'static str {
    match content {
        ItemContent::Note(_) => "note",
        ItemContent::Login(_) => "login",
        ItemContent::Alias(_) => "alias",
        ItemContent::CreditCard(_) => "credit_card",
        ItemContent::Identity(_) => "identity",
        ItemContent::SshKey(_) => "ssh_key",
        ItemContent::Wifi(_) => "wifi",
        ItemContent::Custom(_) => "custom",
    }
}

async fn collect_items(
    client: &PassClient,
    share_id: &ShareId,
    include_fields: bool,
) -> Result<Vec<ItemCap>> {
    let items = client
        .list_items(share_id)
        .await
        .context("Error listing items")?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        // Field NAMES only (never values): lets an agent target a `pass://` field.
        let fields = if include_fields {
            Some(item.fields().into_iter().map(|(name, _)| name).collect())
        } else {
            None
        };
        out.push(ItemCap {
            uri: format!("pass://{}/{}", share_id, item.id),
            item_id: item.id.to_string(),
            title: item.content.title.clone(),
            item_type: item_type_str(&item.content.content).to_string(),
            fields,
        });
    }
    Ok(out)
}

pub async fn run(
    client: PassClient,
    include_items: bool,
    include_fields: bool,
    output: Option<OutputFormat>,
) -> Result<()> {
    // Agent-facing command: default to JSON so callers can parse it directly.
    let output = output.unwrap_or(OutputFormat::Json);

    let agent_session = client.is_agent_session();
    let name = client
        .get_personal_access_token_name()
        .await
        .context("Error getting personal access token name")?;
    let identity = if agent_session {
        format!("[Agent] {name}")
    } else {
        name
    };

    let shares = client.list_shares().await.context("Error listing shares")?;
    let mut vaults = Vec::new();
    for share in shares.into_iter().filter(|s| s.is_vault_share()) {
        let perm = share.share_role.clone().to_permission();
        let role = share.share_role.to_string();
        let name = match client
            .open_vault_share_content(&share.id, share.content)
            .await
        {
            Ok(content) => content.name,
            Err(_) => "ERROR".to_string(),
        };
        let items = if include_items {
            Some(collect_items(&client, &share.id, include_fields).await?)
        } else {
            None
        };
        vaults.push(VaultCap {
            share_id: share.id.to_string(),
            name,
            role,
            can_read: perm.has_flag(PermissionFlag::Read),
            can_create: perm.has_flag(PermissionFlag::Create),
            can_update: perm.has_flag(PermissionFlag::Update),
            can_trash: perm.has_flag(PermissionFlag::Trash),
            can_delete: perm.has_flag(PermissionFlag::Delete),
            can_admin: perm.has_flag(PermissionFlag::Admin),
            items,
        });
    }

    let caps = Capabilities {
        agent_session,
        identity,
        vault_count: vaults.len(),
        vaults,
    };

    match output {
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&caps).context("Error serializing capabilities")?
            );
        }
        OutputFormat::Human => {
            println!("- Identity: {}", caps.identity);
            println!("- Agent session: {}", caps.agent_session);
            println!("- Vaults ({}):", caps.vault_count);
            for v in &caps.vaults {
                let mut perms = Vec::new();
                if v.can_read {
                    perms.push("read");
                }
                if v.can_create {
                    perms.push("create");
                }
                if v.can_update {
                    perms.push("update");
                }
                if v.can_trash {
                    perms.push("trash");
                }
                if v.can_delete {
                    perms.push("delete");
                }
                if v.can_admin {
                    perms.push("admin");
                }
                println!(
                    "  - [{}] {} | Role={} | {}",
                    v.share_id,
                    v.name,
                    v.role,
                    perms.join(",")
                );
                if let Some(items) = &v.items {
                    for it in items {
                        let f = it
                            .fields
                            .as_ref()
                            .map(|f| format!(" | fields: {}", f.join(", ")))
                            .unwrap_or_default();
                        println!(
                            "      - {} [{}] ({}){}",
                            it.title, it.item_id, it.item_type, f
                        );
                    }
                }
            }
        }
    }

    Ok(())
}
