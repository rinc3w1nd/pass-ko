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

use crate::commands::item::agent_monitor::send_reason_if_agent_with_name;
use crate::commands::item::common::{self, ItemQuery, ShareQuery};
use crate::commands::item::totp::generate_totp_token;
use crate::commands::secret_resolver::{ItemReference, TotpOutput};
use crate::commands::{OutputFormat, settings_helper};
use crate::helpers::CliPassClient as PassClient;
use crate::telemetry::event::CommandEvent;
use anyhow::{Context, Result, anyhow, bail};
use pass::FindItemQuery;
use pass::domain::{EventAction, Field, Item};
use std::fmt::Write as _;

pub enum ViewItemQuery {
    Ids {
        share_query: ShareQuery,
        item_query: ItemQuery,
        field: Option<String>,
    },
    Uri(String),
}

impl ViewItemQuery {
    pub fn new(
        share_id: Option<String>,
        vault_name: Option<String>,
        item_id: Option<String>,
        item_title: Option<String>,
        field: Option<String>,
        uri: Option<String>,
    ) -> Result<Self> {
        // If URI is provided, that's the only valid combination
        if let Some(uri_value) = uri {
            if share_id.is_some()
                || vault_name.is_some()
                || item_id.is_some()
                || item_title.is_some()
            {
                return Err(anyhow!(
                    "When using URI, do not provide share-id, vault-name, item-id, or item-title"
                ));
            }
            return Ok(Self::Uri(uri_value));
        }

        let share_query = ShareQuery::new(share_id, vault_name)?;
        let item_query = ItemQuery::new(item_id, item_title)?;

        Ok(Self::Ids {
            share_query,
            item_query,
            field,
        })
    }
}

pub async fn run(
    client: PassClient,
    query: ViewItemQuery,
    output: Option<OutputFormat>,
    reveal: bool,
) -> Result<()> {
    // [agentic-access] Agent sessions must not leak secret VALUES into the agent's
    // output/context, but non-secret fields (username, url, titles, ...) stay visible
    // so the agent can confirm it has the right item without spending a --reveal. Only
    // secret fields (passwords, keys, TOTP, card/PIN, SSN/passport/license, custom
    // hidden fields) require --reveal; the whole-item view conceals only those values.
    // Resolve output format from settings if not provided
    let output = match output {
        Some(fmt) => fmt,
        None => settings_helper::get_default_format(&client)
            .await?
            .unwrap_or(OutputFormat::Human),
    };

    let (item, effective_field, totp) = match query {
        ViewItemQuery::Ids {
            share_query,
            item_query,
            field,
        } => {
            client
                .emit_telemetry(&CommandEvent::new("item-view-args"))
                .await;
            let share_id = share_query.share_id(&client).await?;
            let item_id = item_query.item_id(&share_id, &client).await?;
            common::ensure_sensitive_content_visible(&client, &share_id).await?;
            let item = client
                .view_item(&share_id, &item_id)
                .await
                .context("Error retrieving item")?;
            send_reason_if_agent_with_name(
                &client,
                EventAction::ItemRead,
                &share_id,
                Some(&item_id),
                Some(&item.item.content.title),
            )
            .await?;
            client.mark_item_read(&share_id, &item_id).await;
            (item, field, None)
        }
        ViewItemQuery::Uri(uri) => {
            client
                .emit_telemetry(&CommandEvent::new("item-view-uri"))
                .await;
            let reference = ItemReference::parse(&uri).context("Invalid item reference")?;
            let totp = reference.totp;
            let item_query = FindItemQuery::new(&reference.share_id, &reference.item_id);
            let item = client
                .find_item(item_query)
                .await
                .context("Error retrieving item")?;
            common::ensure_sensitive_content_visible(&client, &item.share_id).await?;
            let full_item = client
                .view_item(&item.share_id, &item.id)
                .await
                .context("Error fetching item details")?;
            send_reason_if_agent_with_name(
                &client,
                EventAction::ItemRead,
                &item.share_id,
                Some(&item.id),
                Some(&full_item.item.content.title),
            )
            .await?;
            client.mark_item_read(&item.share_id, &item.id).await;
            (full_item, reference.field_name, totp)
        }
    };

    if let Some(field) = effective_field {
        match item.item.get_field(&field) {
            Some(resolved) => {
                if client.is_agent_session() && !reveal && is_secret_field(&field, &resolved) {
                    bail!(
                        "Refusing to print secret field `{field}` in an agent session.\n\
                         Consume it with `pass-cli run -- <cmd>` or `pass-cli inject`, or pass \
                         --reveal to print it (still audited). Non-secret fields print without --reveal."
                    );
                }
                match resolved {
                    Field::Totp(totp_uri) => {
                        let output = totp.unwrap_or_default();
                        let value = match output {
                            TotpOutput::Uri => totp_uri,
                            TotpOutput::Code => generate_totp_token(&totp_uri)?,
                        };
                        println!("{}", value);
                    }
                    field_value => println!("{}", field_value.value()),
                }
            }
            None => bail!("Field does not exist: {}", field),
        }
    } else {
        // In an agent session without --reveal, conceal only the secret VALUES;
        // all metadata (title, ids, non-secret fields, attachments) stays visible.
        let conceal = client.is_agent_session() && !reveal;
        let secret_values = if conceal {
            collect_secret_values(&item.item)
        } else {
            Vec::new()
        };
        match output {
            OutputFormat::Json => {
                let as_json =
                    serde_json::to_string_pretty(&item).context("Error serializing item")?;
                println!("{}", conceal_secret_values(&as_json, &secret_values));
            }
            OutputFormat::Human => {
                let mut buf = String::new();
                writeln!(buf, "- Title: {}", item.item.content.title).ok();
                writeln!(buf, "- ID: {}", item.item.id).ok();
                writeln!(buf, "- ShareID: {}", item.item.share_id).ok();
                writeln!(buf, "- Item ID: {}", item.item.id).ok();
                writeln!(buf, "- Last used: {}", format_last_use_time(&item.item)).ok();
                if !item.item.content.note.is_empty() {
                    writeln!(buf, "- Note: {}", item.item.content.note).ok();
                }
                writeln!(buf, "------").ok();
                let content = item.item.content.pretty_print();
                if !content.is_empty() {
                    writeln!(buf, "{}", content).ok();
                    writeln!(buf, "------").ok();
                }
                if !item.attachments.is_empty() {
                    writeln!(buf, "- Attachments:").ok();
                    for attachment in &item.attachments {
                        writeln!(buf, "--- Attachment name: {}", attachment.content.name).ok();
                        writeln!(
                            buf,
                            "--- Attachment size: {}",
                            human_readable_size(attachment.size)
                        )
                        .ok();
                        writeln!(buf, "--- Attachment type: {}", attachment.content.mime_type).ok();
                        writeln!(buf, "--- Attachment ID: {}", attachment.id).ok();
                        writeln!(buf).ok();
                    }
                }
                print!("{}", conceal_secret_values(&buf, &secret_values));
            }
        };
    }

    Ok(())
}

const CONCEALED: &str = "<concealed; use --reveal to show>";

/// Whether a field carries a secret VALUE that must not print in an agent session
/// without --reveal. Secret = any custom hidden field or TOTP (by Field variant),
/// plus the built-in credential/sensitive fields, which the item model emits as
/// `Field::Text` (password, card number/CVV/PIN, SSH private key, Wi-Fi password,
/// SSN/passport/license). Everything else is visible metadata.
fn is_secret_field(name: &str, field: &Field) -> bool {
    if matches!(field, Field::Hidden(_) | Field::Totp(_)) {
        return true;
    }
    // Unqualify section-scoped custom names like "Section.field".
    let n = name.rsplit('.').next().unwrap_or(name).to_lowercase();
    matches!(
        n.as_str(),
        "password"
            | "totp"
            | "totp_uri"
            | "number"
            | "verification_number"
            | "cvv"
            | "cvc"
            | "pin"
            | "private_key"
            | "private key"
            | "social_security_number"
            | "passport_number"
            | "license_number"
    )
}

/// Collect the non-empty secret values of an item, for concealment in a full view.
fn collect_secret_values(item: &Item) -> Vec<String> {
    item.fields()
        .into_iter()
        .filter(|(name, field)| is_secret_field(name, field))
        .map(|(_, field)| field.value())
        .filter(|v| !v.is_empty())
        .collect()
}

/// Replace each secret value (and its JSON-escaped form) with a concealment marker.
fn conceal_secret_values(rendered: &str, secret_values: &[String]) -> String {
    let mut out = rendered.to_string();
    for value in secret_values {
        if value.is_empty() {
            continue;
        }
        out = out.replace(value, CONCEALED);
        if let Ok(json) = serde_json::to_string(value) {
            let escaped = &json[1..json.len() - 1];
            if escaped != value {
                out = out.replace(escaped, CONCEALED);
            }
        }
    }
    out
}

fn format_last_use_time(item: &Item) -> String {
    item.last_use_time
        .map(|t| t.to_string())
        .unwrap_or_else(|| "Never".to_string())
}

pub(crate) fn human_readable_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut size = bytes as f64;
    let mut unit_index = 0;

    while size >= 1024.0 && unit_index < UNITS.len() - 1 {
        size /= 1024.0;
        unit_index += 1;
    }

    if unit_index == 0 {
        format!("{} {}", size as usize, UNITS[unit_index])
    } else {
        format!("{:.2} {}", size, UNITS[unit_index])
    }
}
