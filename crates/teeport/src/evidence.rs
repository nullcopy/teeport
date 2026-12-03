use serde_json::Value;
use teeport_api::Error;
use teeport_crypto::CanonicalPublicKey;

/// Untrusted extracted wire evidence. It cannot be used as authorization.
pub struct Evidence {
    pub key: CanonicalPublicKey,
    pub quote: Vec<u8>,
    pub event_log: String,
    pub vm_config: String,
}

pub fn parse(bytes: &[u8], model: &str, nonce: &[u8; 32]) -> Result<Evidence, Error> {
    let deny = || Error::AdmissionDenied;
    teeport_attestation::validate_evidence_json(bytes).map_err(|_| deny())?;
    let root: Value = serde_json::from_slice(bytes).map_err(|_| deny())?;
    let text = |name| root.get(name).and_then(Value::as_str).ok_or_else(deny);
    if text("model")? != model
        || text("nonce")? != hex::encode(nonce)
        || text("signing_algo")? != "ecdsa"
    {
        return Err(deny());
    }
    let alias = |name| {
        root.get(name)
            .map(|value| value.as_str().ok_or_else(deny))
            .transpose()
    };
    let first = alias("signing_key")?;
    let second = alias("signing_public_key")?;
    let key =
        CanonicalPublicKey::from_hex(first.or(second).ok_or_else(deny)?).map_err(|_| deny())?;
    if let (Some(_), Some(second)) = (first, second) {
        if CanonicalPublicKey::from_hex(second).map_err(|_| deny())? != key {
            return Err(deny());
        }
    }
    if let Some(address) = root.get("signing_address") {
        let address = address.as_str().ok_or_else(deny)?;
        let address = address.strip_prefix("0x").unwrap_or(address);
        if address.len() != 40
            || hex::decode(address).map_err(|_| deny())? != key.ethereum_address()
        {
            return Err(deny());
        }
    }
    let evidence = root.pointer("/attestation/evidence").ok_or_else(deny)?;
    let quote = evidence
        .get("quote")
        .and_then(Value::as_str)
        .ok_or_else(deny)?;
    if quote.len() > 128 * 1024 {
        return Err(deny());
    }
    let quote = hex::decode(quote).map_err(|_| deny())?;
    if let Some(alias) = root.get("intel_quote") {
        let alias = alias.as_str().ok_or_else(deny)?;
        if alias.len() > 128 * 1024 || hex::decode(alias).map_err(|_| deny())? != quote {
            return Err(deny());
        }
    }
    let event_log = evidence
        .get("event_log")
        .and_then(Value::as_str)
        .ok_or_else(deny)?;
    let vm_config = evidence
        .get("vm_config")
        .and_then(Value::as_str)
        .ok_or_else(deny)?;
    if event_log.len() > 4 * 1024 * 1024 || vm_config.len() > 64 * 1024 {
        return Err(deny());
    }
    Ok(Evidence {
        key,
        quote,
        event_log: event_log.to_owned(),
        vm_config: vm_config.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn untrusted_extraction_requires_exact_echoes_types_and_alias_agreement() {
        let key = teeport_crypto::ReplyKey::generate().unwrap().public_key();
        let nonce = [7u8; 32];
        let value = json!({
            "model":"wire-model","nonce":hex::encode(nonce),"signing_algo":"ecdsa",
            "signing_key":key.to_hex(),"signing_public_key":key.to_hex(),
            "signing_address":format!("0x{}", hex::encode(key.ethereum_address())),
            "intel_quote":"00",
            "attestation":{"evidence":{"quote":"00","event_log":"[]","vm_config":"{}"}},
            "verified":true
        });
        // Success extracts untrusted bytes; the deliberately invalid one-byte
        // quote cannot construct VerifiedCpu or any admission.
        assert!(parse(&serde_json::to_vec(&value).unwrap(), "wire-model", &nonce).is_ok());
        for (pointer, replacement) in [
            ("/model", json!("wrong")),
            ("/nonce", json!(hex::encode([8u8; 32]))),
            ("/signing_algo", json!("ed25519")),
            ("/signing_key", json!(1)),
            ("/signing_public_key", json!("00")),
            (
                "/signing_address",
                json!("0x0000000000000000000000000000000000000000"),
            ),
            ("/intel_quote", json!("01")),
            ("/attestation/evidence/event_log", json!([])),
            ("/attestation/evidence/vm_config", json!({})),
        ] {
            let mut altered = value.clone();
            *altered.pointer_mut(pointer).unwrap() = replacement;
            assert!(parse(&serde_json::to_vec(&altered).unwrap(), "wire-model", &nonce).is_err());
        }
        let bytes = serde_json::to_string(&value).unwrap();
        let duplicate = format!("{{\"model\":\"wire-model\",{}", &bytes[1..]);
        assert!(parse(duplicate.as_bytes(), "wire-model", &nonce).is_err());
    }
}
