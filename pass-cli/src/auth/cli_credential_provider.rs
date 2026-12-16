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

use anyhow::Result;
use pass::auth::CredentialProvider;

pub const PERSONAL_ACCESS_TOKEN_ENV_VAR: &str = "PROTON_PASS_PERSONAL_ACCESS_TOKEN";
pub const PERSONAL_ACCESS_TOKEN_FILE_ENV_VAR: &str = "PROTON_PASS_PERSONAL_ACCESS_TOKEN_FILE";

pub struct CliCredentialProvider;

#[async_trait::async_trait]
impl CredentialProvider for CliCredentialProvider {
    async fn get_extra_password(&self) -> Result<String> {
        crate::client::get_extra_password()
    }

    async fn get_personal_access_token(&self) -> Result<String> {
        // [agentic-access] Accept the token from a file as well as the env var, so the
        // long-lived token need not sit in the agent's environment/instructions/context.
        // Mirrors PROTON_PASS_EXTRA_PASSWORD_FILE / PROTON_PASS_SSH_KEY_PASSWORD_FILE.
        if let Ok(token) = std::env::var(PERSONAL_ACCESS_TOKEN_ENV_VAR) {
            return Ok(token);
        }
        if let Ok(path) = std::env::var(PERSONAL_ACCESS_TOKEN_FILE_ENV_VAR) {
            let token = std::fs::read_to_string(&path).map_err(|e| {
                anyhow::anyhow!("Error reading {PERSONAL_ACCESS_TOKEN_FILE_ENV_VAR} ({path}): {e}")
            })?;
            return Ok(token.trim().to_string());
        }
        Err(anyhow::anyhow!(
            "Personal access token not found. Set {PERSONAL_ACCESS_TOKEN_ENV_VAR}, or {PERSONAL_ACCESS_TOKEN_FILE_ENV_VAR} to a file containing it."
        ))
    }
}
