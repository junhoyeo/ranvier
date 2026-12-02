//! Protocol models and their canonical commitments.

use crate::json::Json;
use crate::sha256::sha256_hex;
use std::collections::BTreeMap;
use std::fmt;

pub const ZERO_DIGEST: &str = "0000000000000000000000000000000000000000000000000000000000000000";
pub const HEX_DIGEST_LENGTH: usize = 64;

pub const STATUS_SUCCESS: &str = "success";
pub const STATUS_ABORT: &str = "abort";
pub const STATUS_DISCARD: &str = "discard";

#[derive(Debug, Clone, PartialEq)]
pub struct ModelError {
    pub message: String,
}

impl ModelError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.message)
    }
}

impl std::error::Error for ModelError {}

pub type ModelResult<T> = Result<T, ModelError>;

pub fn digest_of(value: &Json) -> String {
    sha256_hex(value.encode().as_bytes())
}

fn require_digest(value: &Json, name: &str) -> ModelResult<String> {
    let text = value
        .as_str()
        .ok_or_else(|| ModelError::new(format!("{}: expected a string", name)))?;
    if text.len() != HEX_DIGEST_LENGTH
        || !text
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
    {
        return Err(ModelError::new(format!(
            "{}: expected 64 lowercase hex characters",
            name
        )));
    }
    Ok(text.to_string())
}

fn require_str(value: &Json, name: &str) -> ModelResult<String> {
    value
        .as_str()
        .map(|text| text.to_string())
        .ok_or_else(|| ModelError::new(format!("{}: expected a string", name)))
}

fn require_int(value: &Json, name: &str) -> ModelResult<i64> {
    value
        .as_i64()
        .ok_or_else(|| ModelError::new(format!("{}: expected an integer", name)))
}

fn require_object<'a>(value: &'a Json, name: &str) -> ModelResult<&'a BTreeMap<String, Json>> {
    value
        .as_object()
        .ok_or_else(|| ModelError::new(format!("{}: expected an object", name)))
}

fn require_array<'a>(value: &'a Json, name: &str) -> ModelResult<&'a Vec<Json>> {
    value
        .as_array()
        .ok_or_else(|| ModelError::new(format!("{}: expected an array", name)))
}

fn field<'a>(object: &'a BTreeMap<String, Json>, key: &str) -> ModelResult<&'a Json> {
    object
        .get(key)
        .ok_or_else(|| ModelError::new(format!("missing field '{}'", key)))
}

fn require_fields<'a>(
    value: &'a Json,
    name: &str,
    allowed: &[&str],
) -> ModelResult<&'a BTreeMap<String, Json>> {
    let object = require_object(value, name)?;
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(ModelError::new(format!(
            "{}: unknown field '{}'", name, key
        )));
    }
    Ok(object)
}

fn require_text<'a>(value: &'a Json, name: &str) -> ModelResult<&'a str> {
    value
        .as_str()
        .filter(|text| !text.is_empty())
        .ok_or_else(|| ModelError::new(format!("{}: expected a nonempty string", name)))
}

fn require_bounded_int(value: &Json, name: &str, minimum: i64) -> ModelResult<i64> {
    let number = require_int(value, name)?;
    if !(minimum..=crate::json::MAX_SAFE_INTEGER).contains(&number) {
        return Err(ModelError::new(format!("{}: integer out of range", name)));
    }
    Ok(number)
}

#[derive(Debug, Clone, PartialEq)]
pub struct GasParameters {
    pub max_gas_per_tx: i64,
    pub gas_unit_price: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct VmDescriptor {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PolicyModuleDescriptor {
    pub address: String,
    pub module: String,
    pub version: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct BlockContext {
    pub height: i64,
    pub hash: String,
    pub timestamp_secs: i64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Transaction {
    pub index: i64,
    pub sender: String,
    pub sequence_number: i64,
    pub payload: Json,
}

impl Transaction {
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("index".to_string(), Json::Int(self.index));
        map.insert("sender".to_string(), Json::Str(self.sender.clone()));
        map.insert(
            "sequence_number".to_string(),
            Json::Int(self.sequence_number),
        );
        map.insert("payload".to_string(), self.payload.clone());
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> ModelResult<Self> {
        let object = require_fields(
            value,
            "transaction",
            &["index", "sender", "sequence_number", "payload"],
        )?;
        let payload = field(object, "payload")?;
        let properties = require_object(payload, "transaction.payload")?;
        require_text(field(properties, "kind")?, "transaction.payload.kind")?;
        Ok(Self {
            index: require_bounded_int(field(object, "index")?, "transaction.index", 0)?,
            sender: require_text(field(object, "sender")?, "transaction.sender")?.to_owned(),
            sequence_number: require_bounded_int(
                field(object, "sequence_number")?,
                "transaction.sequence_number",
                0,
            )?,
            payload: payload.clone(),
        })
    }

    pub fn digest(&self) -> String {
        digest_of(&self.to_json())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct InputManifest {
    pub version: i64,
    pub network_domain: String,
    pub epoch: i64,
    pub round: i64,
    pub parent_state_root: String,
    pub gas_parameters: GasParameters,
    pub vm: VmDescriptor,
    pub policy_module: PolicyModuleDescriptor,
    pub block_context: BlockContext,
    pub transactions: Vec<Transaction>,
}

impl InputManifest {
    pub fn to_json(&self) -> Json {
        let mut gas = BTreeMap::new();
        gas.insert(
            "max_gas_per_tx".to_string(),
            Json::Int(self.gas_parameters.max_gas_per_tx),
        );
        gas.insert(
            "gas_unit_price".to_string(),
            Json::Int(self.gas_parameters.gas_unit_price),
        );

        let mut vm = BTreeMap::new();
        vm.insert("name".to_string(), Json::Str(self.vm.name.clone()));
        vm.insert("version".to_string(), Json::Str(self.vm.version.clone()));

        let mut policy = BTreeMap::new();
        policy.insert("address".to_string(), Json::Str(self.policy_module.address.clone()));
        policy.insert("module".to_string(), Json::Str(self.policy_module.module.clone()));
        policy.insert("version".to_string(), Json::Int(self.policy_module.version));

        let mut block = BTreeMap::new();
        block.insert("height".to_string(), Json::Int(self.block_context.height));
        block.insert("hash".to_string(), Json::Str(self.block_context.hash.clone()));
        block.insert(
            "timestamp_secs".to_string(),
            Json::Int(self.block_context.timestamp_secs),
        );

        let mut map = BTreeMap::new();
        map.insert("version".to_string(), Json::Int(self.version));
        map.insert(
            "network_domain".to_string(),
            Json::Str(self.network_domain.clone()),
        );
        map.insert("epoch".to_string(), Json::Int(self.epoch));
        map.insert("round".to_string(), Json::Int(self.round));
        map.insert(
            "parent_state_root".to_string(),
            Json::Str(self.parent_state_root.clone()),
        );
        map.insert("gas_parameters".to_string(), Json::Object(gas));
        map.insert("vm".to_string(), Json::Object(vm));
        map.insert("policy_module".to_string(), Json::Object(policy));
        map.insert("block_context".to_string(), Json::Object(block));
        map.insert(
            "transactions".to_string(),
            Json::Array(self.transactions.iter().map(Transaction::to_json).collect()),
        );
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> ModelResult<Self> {
        let object = require_fields(
            value,
            "manifest",
            &[
                "version",
                "network_domain",
                "epoch",
                "round",
                "parent_state_root",
                "gas_parameters",
                "vm",
                "policy_module",
                "block_context",
                "transactions",
            ],
        )?;
        let gas = require_fields(
            field(object, "gas_parameters")?,
            "gas_parameters",
            &["max_gas_per_tx", "gas_unit_price"],
        )?;
        let vm = require_fields(field(object, "vm")?, "vm", &["name", "version"])?;
        let policy = require_fields(
            field(object, "policy_module")?,
            "policy_module",
            &["address", "module", "version"],
        )?;
        let block = require_fields(
            field(object, "block_context")?,
            "block_context",
            &["height", "hash", "timestamp_secs"],
        )?;
        let transactions = require_array(field(object, "transactions")?, "transactions")?
            .iter()
            .map(Transaction::from_json)
            .collect::<ModelResult<Vec<_>>>()?;

        for (position, transaction) in transactions.iter().enumerate() {
            if transaction.index != position as i64 {
                return Err(ModelError::new(format!(
                    "transactions: position {} carries index {}; the coordinator assigns order positionally",
                    position, transaction.index
                )));
            }
        }

        Ok(Self {
            version: require_bounded_int(field(object, "version")?, "version", 1)?,
            network_domain: require_text(field(object, "network_domain")?, "network_domain")?
                .to_owned(),
            epoch: require_bounded_int(field(object, "epoch")?, "epoch", 0)?,
            round: require_bounded_int(field(object, "round")?, "round", 0)?,
            parent_state_root: require_digest(
                field(object, "parent_state_root")?,
                "parent_state_root",
            )?,
            gas_parameters: GasParameters {
                max_gas_per_tx: require_bounded_int(
                    field(gas, "max_gas_per_tx")?,
                    "gas.max_gas_per_tx",
                    0,
                )?,
                gas_unit_price: require_bounded_int(
                    field(gas, "gas_unit_price")?,
                    "gas.gas_unit_price",
                    0,
                )?,
            },
            vm: VmDescriptor {
                name: require_text(field(vm, "name")?, "vm.name")?.to_owned(),
                version: require_text(field(vm, "version")?, "vm.version")?.to_owned(),
            },
            policy_module: PolicyModuleDescriptor {
                address: require_text(field(policy, "address")?, "policy.address")?.to_owned(),
                module: require_text(field(policy, "module")?, "policy.module")?.to_owned(),
                version: require_bounded_int(field(policy, "version")?, "policy.version", 0)?,
            },
            block_context: BlockContext {
                height: require_bounded_int(field(block, "height")?, "block.height", 0)?,
                hash: require_digest(field(block, "hash")?, "block.hash")?,
                timestamp_secs: require_bounded_int(
                    field(block, "timestamp_secs")?,
                    "block.timestamp_secs",
                    0,
                )?,
            },
            transactions,
        })
    }

    pub fn digest(&self) -> String {
        digest_of(&self.to_json())
    }

    pub fn transaction_digests(&self) -> Vec<String> {
        self.transactions.iter().map(Transaction::digest).collect()
    }

    pub fn transaction_root(&self) -> String {
        let mut map = BTreeMap::new();
        map.insert(
            "kind".to_string(),
            Json::Str("ranvier/transaction-root/v1".to_string()),
        );
        map.insert(
            "digests".to_string(),
            Json::Array(
                self.transaction_digests()
                    .into_iter()
                    .map(Json::Str)
                    .collect(),
            ),
        );
        digest_of(&Json::Object(map))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct StateWrite {
    pub key: String,
    pub value: Json,
    pub deleted: bool,
}

impl StateWrite {
    pub fn put(key: impl Into<String>, value: Json) -> Self {
        Self {
            key: key.into(),
            value,
            deleted: false,
        }
    }

    pub fn delete(key: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            value: Json::Null,
            deleted: true,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("key".to_string(), Json::Str(self.key.clone()));
        if self.deleted {
            map.insert("deleted".to_string(), Json::Bool(true));
        } else {
            map.insert("value".to_string(), self.value.clone());
        }
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> ModelResult<Self> {
        let object = require_object(value, "write")?;
        let deleted = object
            .get("deleted")
            .and_then(Json::as_bool)
            .unwrap_or(false);
        Ok(Self {
            key: require_str(field(object, "key")?, "write.key")?,
            value: object.get("value").cloned().unwrap_or(Json::Null),
            deleted,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EventRecord {
    pub event_type: String,
    pub data: Json,
}

impl EventRecord {
    pub fn new(event_type: impl Into<String>, data: Json) -> Self {
        Self {
            event_type: event_type.into(),
            data,
        }
    }

    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("type".to_string(), Json::Str(self.event_type.clone()));
        map.insert("data".to_string(), self.data.clone());
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> ModelResult<Self> {
        let object = require_object(value, "event")?;
        Ok(Self {
            event_type: require_str(field(object, "type")?, "event.type")?,
            data: field(object, "data")?.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct TransactionResult {
    pub index: i64,
    pub status: String,
    pub abort_code: Option<i64>,
    pub gas_used: i64,
    pub sequence_number: i64,
    pub writes: Vec<StateWrite>,
    pub events: Vec<EventRecord>,
}

impl TransactionResult {
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("index".to_string(), Json::Int(self.index));
        map.insert("status".to_string(), Json::Str(self.status.clone()));
        map.insert(
            "abort_code".to_string(),
            match self.abort_code {
                Some(code) => Json::Int(code),
                None => Json::Null,
            },
        );
        map.insert("gas_used".to_string(), Json::Int(self.gas_used));
        map.insert(
            "sequence_number".to_string(),
            Json::Int(self.sequence_number),
        );
        map.insert(
            "writes".to_string(),
            Json::Array(self.writes.iter().map(StateWrite::to_json).collect()),
        );
        map.insert(
            "events".to_string(),
            Json::Array(self.events.iter().map(EventRecord::to_json).collect()),
        );
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> ModelResult<Self> {
        let object = require_object(value, "transaction_result")?;
        let status = require_str(field(object, "status")?, "result.status")?;
        if ![STATUS_SUCCESS, STATUS_ABORT, STATUS_DISCARD].contains(&status.as_str()) {
            return Err(ModelError::new("result.status: unknown status"));
        }
        Ok(Self {
            index: require_int(field(object, "index")?, "result.index")?,
            status,
            abort_code: match field(object, "abort_code")? {
                Json::Null => None,
                other => Some(require_int(other, "result.abort_code")?),
            },
            gas_used: require_int(field(object, "gas_used")?, "result.gas_used")?,
            sequence_number: require_int(
                field(object, "sequence_number")?,
                "result.sequence_number",
            )?,
            writes: require_array(field(object, "writes")?, "result.writes")?
                .iter()
                .map(StateWrite::from_json)
                .collect::<ModelResult<Vec<_>>>()?,
            events: require_array(field(object, "events")?, "result.events")?
                .iter()
                .map(EventRecord::from_json)
                .collect::<ModelResult<Vec<_>>>()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ResultReceipt {
    pub manifest_digest: String,
    pub parent_state_root: String,
    pub final_state_root: String,
    pub worker_name: String,
    pub worker_version: String,
    pub transactions: Vec<TransactionResult>,
    pub total_gas_used: i64,
}

impl ResultReceipt {
    /// The committed representation.
    ///
    /// The execution mode is transport metadata and is excluded so that a
    /// sequential run and a Block-STM run of the same batch commit to the same
    /// digest.
    pub fn to_json(&self) -> Json {
        let mut map = BTreeMap::new();
        map.insert("version".to_string(), Json::Int(1));
        map.insert(
            "manifest_digest".to_string(),
            Json::Str(self.manifest_digest.clone()),
        );
        map.insert(
            "parent_state_root".to_string(),
            Json::Str(self.parent_state_root.clone()),
        );
        map.insert(
            "final_state_root".to_string(),
            Json::Str(self.final_state_root.clone()),
        );
        map.insert("worker_name".to_string(), Json::Str(self.worker_name.clone()));
        map.insert(
            "worker_version".to_string(),
            Json::Str(self.worker_version.clone()),
        );
        map.insert(
            "transactions".to_string(),
            Json::Array(self.transactions.iter().map(TransactionResult::to_json).collect()),
        );
        map.insert("total_gas_used".to_string(), Json::Int(self.total_gas_used));
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> ModelResult<Self> {
        let object = require_object(value, "receipt")?;
        let transactions = require_array(field(object, "transactions")?, "receipt.transactions")?
            .iter()
            .map(TransactionResult::from_json)
            .collect::<ModelResult<Vec<_>>>()?;
        let receipt = Self {
            manifest_digest: require_digest(
                field(object, "manifest_digest")?,
                "receipt.manifest_digest",
            )?,
            parent_state_root: require_digest(
                field(object, "parent_state_root")?,
                "receipt.parent_state_root",
            )?,
            final_state_root: require_digest(
                field(object, "final_state_root")?,
                "receipt.final_state_root",
            )?,
            worker_name: require_str(field(object, "worker_name")?, "receipt.worker_name")?,
            worker_version: require_str(
                field(object, "worker_version")?,
                "receipt.worker_version",
            )?,
            transactions,
            total_gas_used: require_int(field(object, "total_gas_used")?, "receipt.total_gas_used")?,
        };
        receipt.validate()?;
        Ok(receipt)
    }

    pub fn validate(&self) -> ModelResult<()> {
        let total: i64 = self.transactions.iter().map(|item| item.gas_used).sum();
        if total != self.total_gas_used {
            return Err(ModelError::new(format!(
                "receipt.total_gas_used: {} does not equal the sum of transaction gas {}",
                self.total_gas_used, total
            )));
        }
        for (position, result) in self.transactions.iter().enumerate() {
            if result.index != position as i64 {
                return Err(ModelError::new(format!(
                    "receipt.transactions: position {} carries index {}",
                    position, result.index
                )));
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> String {
        digest_of(&self.to_json())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_manifest() -> InputManifest {
        InputManifest {
            version: 1,
            network_domain: "test".to_string(),
            epoch: 0,
            round: 0,
            parent_state_root: ZERO_DIGEST.to_string(),
            gas_parameters: GasParameters {
                max_gas_per_tx: 100,
                gas_unit_price: 1,
            },
            vm: VmDescriptor {
                name: "ranvier-reference".to_string(),
                version: "0.1.0".to_string(),
            },
            policy_module: PolicyModuleDescriptor {
                address: "0xranvier".to_string(),
                module: "payment_vault".to_string(),
                version: 1,
            },
            block_context: BlockContext {
                height: 1,
                hash: "ab".repeat(32),
                timestamp_secs: 5,
            },
            transactions: vec![Transaction {
                index: 0,
                sender: "alice".to_string(),
                sequence_number: 0,
                payload: Json::Object(BTreeMap::from([("kind".into(), Json::Str("read".into()))])),
            }],
        }
    }

    #[test]
    fn manifest_round_trip_is_stable() {
        let manifest = sample_manifest();
        let encoded = manifest.to_json().encode();
        let parsed = crate::json::parse(&encoded).unwrap();
        let restored = InputManifest::from_json(&parsed).unwrap();
        assert_eq!(restored, manifest);
        assert_eq!(restored.digest(), manifest.digest());
    }

    #[test]
    fn manifest_rejects_out_of_order_transactions() {
        let mut manifest = sample_manifest();
        manifest.transactions[0].index = 3;
        let error =
            InputManifest::from_json(&crate::json::parse(&manifest.to_json().encode()).unwrap())
            .unwrap_err();
        assert!(error.to_string().contains("positionally"));
    }

    #[test]
    fn receipt_rejects_inconsistent_gas() {
        let receipt = ResultReceipt {
            manifest_digest: ZERO_DIGEST.to_string(),
            parent_state_root: ZERO_DIGEST.to_string(),
            final_state_root: ZERO_DIGEST.to_string(),
            worker_name: "w".to_string(),
            worker_version: "1".to_string(),
            transactions: vec![],
            total_gas_used: 3,
        };
        assert!(receipt.validate().is_err());
    }

    #[test]
    fn receipt_commitment_ignores_mode() {
        let base = ResultReceipt {
            manifest_digest: ZERO_DIGEST.to_string(),
            parent_state_root: ZERO_DIGEST.to_string(),
            final_state_root: ZERO_DIGEST.to_string(),
            worker_name: "w".to_string(),
            worker_version: "1".to_string(),
            transactions: vec![],
            total_gas_used: 0,
        };
        let encoded = base.to_json().encode();
        assert!(!encoded.contains("mode"));
    }

    #[test]
    fn transaction_root_binds_every_payload() {
        let manifest = sample_manifest();
        assert_eq!(manifest.transaction_root().len(), 64);
        let mut other = manifest.clone();
        other.transactions[0].sequence_number = 1;
        assert_ne!(other.digest(), manifest.digest());
        assert_ne!(other.transaction_root(), manifest.transaction_root());
    }
}
