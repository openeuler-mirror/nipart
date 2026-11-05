// SPDX-License-Identifier: Apache-2.0

// This file is based on the work of nmstate project(https://nmstate.io/) which
// is under license of Apache 2.0, authors of original file are:
//  * Gris Ge <fge@redhat.com>

use std::collections::HashMap;

use serde::{Deserialize, Deserializer, Serialize};

use crate::JsonDisplay;

/// OpenvSwitch database settings for the OVS `Interface`, `Port` and `Bridge`
/// tables. Values set to `None` are removed from the OVS database, omitting a
/// key preserves its current value.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, JsonDisplay)]
#[non_exhaustive]
pub struct OvsDbIfaceConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ids: Option<HashMap<String, Option<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// OpenvSwitch specific `other_config`. Please refer to
    /// manpage `ovs-vswitchd.conf.db(5)` for more detail.
    pub other_config: Option<HashMap<String, Option<String>>>,
}

impl<'de> Deserialize<'de> for OvsDbIfaceConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let (external_ids, other_config) = deserialize_ovs_db(deserializer)?;
        Ok(Self {
            external_ids,
            other_config,
        })
    }
}

impl OvsDbIfaceConfig {
    #[allow(dead_code)]
    pub(crate) fn get_external_ids(&self) -> HashMap<&str, &str> {
        get_str_map(self.external_ids.as_ref())
    }

    #[allow(dead_code)]
    pub(crate) fn get_other_config(&self) -> HashMap<&str, &str> {
        get_str_map(self.other_config.as_ref())
    }
}

/// OpenvSwitch global database configuration of the `Open_vSwitch` table.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, JsonDisplay)]
#[non_exhaustive]
pub struct OvsDbGlobalConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub external_ids: Option<HashMap<String, Option<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub other_config: Option<HashMap<String, Option<String>>>,
}

impl<'de> Deserialize<'de> for OvsDbGlobalConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let (external_ids, other_config) = deserialize_ovs_db(deserializer)?;
        Ok(Self {
            external_ids,
            other_config,
        })
    }
}

impl OvsDbGlobalConfig {
    pub fn is_none(&self) -> bool {
        self.external_ids.is_none() && self.other_config.is_none()
    }
}

#[allow(dead_code)]
fn get_str_map(
    data: Option<&HashMap<String, Option<String>>>,
) -> HashMap<&str, &str> {
    let mut ret = HashMap::new();
    if let Some(data) = data {
        for (k, v) in data {
            if let Some(v) = v {
                ret.insert(k.as_str(), v.as_str());
            }
        }
    }
    ret
}

fn deserialize_ovs_db<'de, D>(
    deserializer: D,
) -> Result<
    (
        Option<HashMap<String, Option<String>>>,
        Option<HashMap<String, Option<String>>>,
    ),
    D::Error,
>
where
    D: Deserializer<'de>,
{
    let mut value = serde_json::Value::deserialize(deserializer)?;
    let Some(value) = value.as_object_mut() else {
        return Err(serde::de::Error::custom(format!(
            "Expecting dict/HashMap, but got {value:?}"
        )));
    };
    let external_ids = value.remove("external_ids").map(value_to_hash_map);
    let other_config = value.remove("other_config").map(value_to_hash_map);
    if !value.is_empty() {
        let remain_keys: Vec<String> = value.keys().cloned().collect();
        return Err(serde::de::Error::custom(format!(
            "Unsupported section names '{}', only supports \
             `external_ids` and `other_config`",
            remain_keys.join(", ")
        )));
    }
    Ok((external_ids, other_config))
}

fn value_to_hash_map(
    value: serde_json::Value,
) -> HashMap<String, Option<String>> {
    let mut ret: HashMap<String, Option<String>> = HashMap::new();
    if let Some(value) = value.as_object() {
        for (k, v) in value.iter() {
            let v = match &v {
                serde_json::Value::Number(i) => Some({
                    if let Some(i) = i.as_i64() {
                        format!("{i}")
                    } else if let Some(i) = i.as_u64() {
                        format!("{i}")
                    } else if let Some(i) = i.as_f64() {
                        format!("{i}")
                    } else {
                        continue;
                    }
                }),
                serde_json::Value::String(s) => Some(s.to_string()),
                serde_json::Value::Bool(b) => Some(format!("{b}")),
                serde_json::Value::Null => None,
                _ => continue,
            };
            ret.insert(k.to_string(), v);
        }
    }
    ret
}
