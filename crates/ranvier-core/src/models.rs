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
    check_digest(text, name)?;
    Ok(text.to_owned())
}

/// Check the text form of a reference digest, not the contents it names.
pub fn check_digest(text: &str, name: &str) -> ModelResult<()> {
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
    Ok(())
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

/// Require an object with no unknown fields. Callers read each required field separately.
pub fn require_fields<'a>(
    value: &'a Json,
    name: &str,
    allowed: &[&str],
) -> ModelResult<&'a BTreeMap<String, Json>> {
    let object = require_object(value, name)?;
    if let Some(key) = object.keys().find(|key| !allowed.contains(&key.as_str())) {
        return Err(ModelError::new(format!(
            "{}: unknown field '{}'",
            name, key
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
    require_safe(number, name, minimum)?;
    Ok(number)
}

/// Check the canonical integer range and the field's (possibly stricter) lower bound.
pub fn require_safe(value: i64, name: &str, minimum: i64) -> ModelResult<()> {
    let max = crate::json::MAX_SAFE_INTEGER;
    if (minimum.max(-max)..=max).contains(&value) {
        Ok(())
    } else {
        Err(ModelError::new(format!("{}: integer out of range", name)))
    }
}

/// Parsed JSON already has canonical integers; typed Json callers must obey the same range.
fn check_receipt_value(value: &Json, field: &str) -> ModelResult<()> {
    let mut pending = vec![value];
    while let Some(item) = pending.pop() {
        match item {
            Json::Int(number) => require_safe(*number, field, -crate::json::MAX_SAFE_INTEGER)?,
            Json::Array(values) => pending.extend(values),
            Json::Object(values) => pending.extend(values.values()),
            _ => {}
        }
    }
    Ok(())
}

/// Sum of per-transaction gas. Each term and the total must lie in
/// `0..=MAX_SAFE_INTEGER`; a negative term can never offset another.
pub fn checked_total_gas(results: &[TransactionResult]) -> ModelResult<i64> {
    let mut total = 0i64;
    for result in results {
        require_safe(result.gas_used, "result.gas_used", 0)?;
        total = total
            .checked_add(result.gas_used)
            .ok_or_else(|| ModelError::new("receipt.total_gas_used: sum overflows"))?;
        require_safe(total, "receipt.total_gas_used", 0)?;
    }
    Ok(total)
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
        policy.insert(
            "address".to_string(),
            Json::Str(self.policy_module.address.clone()),
        );
        policy.insert(
            "module".to_string(),
            Json::Str(self.policy_module.module.clone()),
        );
        policy.insert("version".to_string(), Json::Int(self.policy_module.version));

        let mut block = BTreeMap::new();
        block.insert("height".to_string(), Json::Int(self.block_context.height));
        block.insert(
            "hash".to_string(),
            Json::Str(self.block_context.hash.clone()),
        );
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
        let object = require_fields(value, "write", &["key", "value", "deleted"])?;
        let deleted = match object.get("deleted") {
            None => false,
            Some(Json::Bool(flag)) => *flag,
            Some(_) => return Err(ModelError::new("write.deleted: expected a boolean")),
        };
        let write = Self {
            key: require_str(field(object, "key")?, "write.key")?,
            value: object.get("value").cloned().unwrap_or(Json::Null),
            deleted,
        };
        write.validate()?;
        Ok(write)
    }

    fn validate(&self) -> ModelResult<()> {
        if self.key.is_empty() {
            return Err(ModelError::new("write.key: expected a nonempty string"));
        }
        if self.deleted && self.value != Json::Null {
            return Err(ModelError::new(
                "write.value: a deleted write carries no value",
            ));
        }
        check_receipt_value(&self.value, "write.value")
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
        let object = require_fields(value, "event", &["type", "data"])?;
        let event = Self {
            event_type: require_str(field(object, "type")?, "event.type")?,
            data: field(object, "data")?.clone(),
        };
        event.validate()?;
        Ok(event)
    }

    fn validate(&self) -> ModelResult<()> {
        if self.event_type.is_empty() {
            return Err(ModelError::new("event.type: expected a nonempty string"));
        }
        if self.data.as_object().is_none() {
            return Err(ModelError::new("event.data: expected an object"));
        }
        check_receipt_value(&self.data, "event.data")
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
        let object = require_fields(
            value,
            "transaction_result",
            &[
                "index",
                "status",
                "abort_code",
                "gas_used",
                "sequence_number",
                "writes",
                "events",
            ],
        )?;
        let status = require_str(field(object, "status")?, "result.status")?;
        let result = Self {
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
        };
        result.validate_fields()?;
        Ok(result)
    }

    fn validate_fields(&self) -> ModelResult<()> {
        if ![STATUS_SUCCESS, STATUS_ABORT, STATUS_DISCARD].contains(&self.status.as_str()) {
            return Err(ModelError::new("result.status: unknown status"));
        }
        require_safe(self.index, "result.index", 0)?;
        require_safe(self.gas_used, "result.gas_used", 0)?;
        require_safe(self.sequence_number, "result.sequence_number", 0)?;
        match (self.status == STATUS_SUCCESS, self.abort_code) {
            (true, None) => {}
            (true, Some(_)) => {
                return Err(ModelError::new(
                    "result.abort_code: a successful transaction carries no abort code",
                ))
            }
            (false, Some(code)) => require_safe(code, "result.abort_code", 1)?,
            (false, None) => {
                return Err(ModelError::new(
                    "result.abort_code: an abort or discard carries an abort code",
                ))
            }
        }
        Ok(())
    }

    fn validate(&self) -> ModelResult<()> {
        self.validate_fields()?;
        self.writes.iter().try_for_each(StateWrite::validate)?;
        self.events.iter().try_for_each(EventRecord::validate)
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
        map.insert(
            "worker_name".to_string(),
            Json::Str(self.worker_name.clone()),
        );
        map.insert(
            "worker_version".to_string(),
            Json::Str(self.worker_version.clone()),
        );
        map.insert(
            "transactions".to_string(),
            Json::Array(
                self.transactions
                    .iter()
                    .map(TransactionResult::to_json)
                    .collect(),
            ),
        );
        map.insert("total_gas_used".to_string(), Json::Int(self.total_gas_used));
        Json::Object(map)
    }

    pub fn from_json(value: &Json) -> ModelResult<Self> {
        let object = require_fields(
            value,
            "receipt",
            &[
                "version",
                "manifest_digest",
                "parent_state_root",
                "final_state_root",
                "worker_name",
                "worker_version",
                "transactions",
                "total_gas_used",
            ],
        )?;
        if require_int(field(object, "version")?, "receipt.version")? != 1 {
            return Err(ModelError::new("receipt.version: unsupported version"));
        }
        let transactions = require_array(field(object, "transactions")?, "receipt.transactions")?
            .iter()
            .map(TransactionResult::from_json)
            .collect::<ModelResult<Vec<_>>>()?;
        let receipt = Self {
            manifest_digest: require_str(
                field(object, "manifest_digest")?,
                "receipt.manifest_digest",
            )?,
            parent_state_root: require_str(
                field(object, "parent_state_root")?,
                "receipt.parent_state_root",
            )?,
            final_state_root: require_str(
                field(object, "final_state_root")?,
                "receipt.final_state_root",
            )?,
            worker_name: require_str(field(object, "worker_name")?, "receipt.worker_name")?,
            worker_version: require_str(
                field(object, "worker_version")?,
                "receipt.worker_version",
            )?,
            transactions,
            total_gas_used: require_int(
                field(object, "total_gas_used")?,
                "receipt.total_gas_used",
            )?,
        };
        receipt.validate_fields()?;
        Ok(receipt)
    }

    pub fn validate(&self) -> ModelResult<()> {
        self.transactions
            .iter()
            .try_for_each(TransactionResult::validate)?;
        self.validate_fields()
    }

    fn validate_fields(&self) -> ModelResult<()> {
        check_digest(&self.manifest_digest, "receipt.manifest_digest")?;
        check_digest(&self.parent_state_root, "receipt.parent_state_root")?;
        check_digest(&self.final_state_root, "receipt.final_state_root")?;
        if self.worker_name.is_empty() || self.worker_version.is_empty() {
            return Err(ModelError::new(
                "receipt: worker name and version must be nonempty",
            ));
        }
        require_safe(self.total_gas_used, "receipt.total_gas_used", 0)?;
        let total = checked_total_gas(&self.transactions)?;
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

    fn result(
        index: i64,
        status: &str,
        abort_code: Option<i64>,
        gas_used: i64,
    ) -> TransactionResult {
        TransactionResult {
            index,
            status: status.to_string(),
            abort_code,
            gas_used,
            sequence_number: index,
            writes: vec![
                StateWrite::put("accounts/a", Json::Int(1)),
                StateWrite::delete("accounts/b"),
            ],
            events: vec![EventRecord::new("t", Json::Object(BTreeMap::new()))],
        }
    }

    fn receipt_of(transactions: Vec<TransactionResult>, total_gas_used: i64) -> ResultReceipt {
        ResultReceipt {
            manifest_digest: ZERO_DIGEST.to_string(),
            parent_state_root: ZERO_DIGEST.to_string(),
            final_state_root: ZERO_DIGEST.to_string(),
            worker_name: "w".to_string(),
            worker_version: "1".to_string(),
            transactions,
            total_gas_used,
        }
    }

    fn parse(text: &str) -> Json {
        crate::json::parse(text).unwrap()
    }

    #[test]
    fn receipt_round_trips_with_every_status() {
        let receipt = receipt_of(
            vec![
                result(0, STATUS_SUCCESS, None, 4),
                result(1, STATUS_ABORT, Some(9), 5),
                result(2, STATUS_DISCARD, Some(3), 0),
            ],
            9,
        );
        receipt.validate().unwrap();
        let encoded = receipt.to_json().encode();
        let restored = ResultReceipt::from_json(&parse(&encoded)).unwrap();
        assert_eq!(restored, receipt);
        assert_eq!(restored.to_json().encode(), encoded);
        assert_eq!(restored.digest(), receipt.digest());
    }

    #[test]
    fn programmatic_gas_cannot_cancel_or_leave_the_safe_range() {
        let negative = receipt_of(
            vec![
                result(0, STATUS_SUCCESS, None, -5),
                result(1, STATUS_SUCCESS, None, 5),
            ],
            0,
        );
        assert!(negative.validate().is_err());
        assert!(checked_total_gas(&negative.transactions).is_err());
        let top = crate::json::MAX_SAFE_INTEGER;
        let at_cap = vec![result(0, STATUS_SUCCESS, None, top)];
        assert_eq!(checked_total_gas(&at_cap).unwrap(), top);
        let over = vec![
            result(0, STATUS_SUCCESS, None, top),
            result(1, STATUS_SUCCESS, None, 1),
        ];
        assert!(checked_total_gas(&over).is_err());
        assert!(receipt_of(vec![], -1).validate().is_err());
    }

    #[test]
    fn result_status_and_abort_code_must_agree() {
        for (status, code) in [
            (STATUS_SUCCESS, Some(1)),
            (STATUS_ABORT, None),
            (STATUS_DISCARD, Some(0)),
            (STATUS_ABORT, Some(-1)),
            ("other", None),
        ] {
            assert!(
                result(0, status, code, 0).validate().is_err(),
                "{status} {code:?}"
            );
        }
        assert!(
            result(0, STATUS_ABORT, Some(crate::json::MAX_SAFE_INTEGER), 0)
                .validate()
                .is_ok()
        );
        assert!(
            result(0, STATUS_ABORT, Some(crate::json::MAX_SAFE_INTEGER + 1), 0)
                .validate()
                .is_err()
        );
    }

    fn with_field(mut object: Json, key: &str, value: Json) -> Json {
        object.as_object_mut().unwrap().insert(key.into(), value);
        object
    }

    #[test]
    fn receipt_decoder_requires_its_version_and_known_fields() {
        let good = receipt_of(vec![result(0, STATUS_SUCCESS, None, 2)], 2).to_json();
        let mut missing_version = good.clone();
        missing_version.as_object_mut().unwrap().remove("version");
        assert!(ResultReceipt::from_json(&missing_version).is_err());
        for (name, value) in [
            ("version", Json::Int(2)),
            ("version", Json::Bool(true)),
            ("worker_name", Json::Str(String::new())),
            ("worker_version", Json::Str(String::new())),
            ("manifest_digest", Json::Str(String::new())),
            ("extra", Json::Null),
        ] {
            assert!(
                ResultReceipt::from_json(&with_field(good.clone(), name, value)).is_err(),
                "{name}"
            );
        }
    }

    #[test]
    fn result_decoder_checks_the_fields_of_nested_events_and_writes() {
        let good = result(0, STATUS_SUCCESS, None, 2).to_json();
        assert!(TransactionResult::from_json(&with_field(good, "extra", Json::Null)).is_err());
        let event = EventRecord::new("Transfer", Json::object()).to_json();
        for (field, value) in [
            ("type", Json::Str(String::new())),
            ("data", Json::Array(vec![])),
            ("extra", Json::Null),
        ] {
            assert!(EventRecord::from_json(&with_field(event.clone(), field, value)).is_err());
        }
        let put = StateWrite::put("accounts/a", Json::Null);
        assert_eq!(StateWrite::from_json(&put.to_json()).unwrap(), put);
        for (field, value) in [
            ("key", Json::Str(String::new())),
            ("deleted", Json::Null),
            ("deleted", Json::Int(1)),
            ("extra", Json::Null),
        ] {
            assert!(StateWrite::from_json(&with_field(put.to_json(), field, value)).is_err());
        }
        let delete = StateWrite::delete("accounts/a");
        assert_eq!(
            StateWrite::from_json(&with_field(delete.to_json(), "value", Json::Null)).unwrap(),
            delete
        );
        assert!(
            StateWrite::from_json(&with_field(delete.to_json(), "value", Json::Int(1))).is_err()
        );
        let outer_bound = crate::json::MAX_SAFE_INTEGER + 1;
        let data = with_field(
            Json::object(),
            "n",
            Json::Array(vec![Json::Int(outer_bound)]),
        );
        assert!(EventRecord::new("sample", data.clone()).validate().is_err());
        assert!(StateWrite::put("objects/a", data).validate().is_err());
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
