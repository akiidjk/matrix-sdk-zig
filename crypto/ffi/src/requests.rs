use matrix_sdk_crypto::{
    OlmMachine,
    types::requests::{AnyIncomingResponse, AnyOutgoingRequest, ToDeviceRequest},
};
use ruma::{
    TransactionId,
    api::{
        IncomingResponseExt,
        client::{
            backup::add_backup_keys,
            keys::{claim_keys, get_keys, upload_keys, upload_signatures, upload_signing_keys},
            message::send_message_event,
            to_device::send_event_to_device,
        },
    },
    events::MessageLikeEventContent,
    exports::http,
    serde::JsonObject,
};
use serde::Serialize;
use serde_json::{Map, Value};

use crate::{
    Code, Result, parse,
    verification::{PendingReset, commit_reset},
};

pub(crate) fn to_value(value: impl Serialize) -> Result<Value> {
    serde_json::to_value(value).map_err(|_| Code::Serialization)
}

fn timeout_ms(timeout: std::time::Duration) -> Result<Value> {
    let millis = u64::try_from(timeout.as_millis()).map_err(|_| Code::Serialization)?;
    Ok(Value::from(millis))
}

#[derive(Clone, Copy, Serialize)]
#[repr(u32)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Kind {
    KeysUpload = 1,
    KeysQuery = 2,
    KeysClaim = 3,
    ToDevice = 4,
    SignatureUpload = 5,
    RoomMessage = 6,
    KeysBackup = 7,
    SigningKeysUpload = 8,
}

#[derive(Serialize)]
pub(crate) struct Request<'a> {
    id: &'a str,
    kind: Kind,
    body: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    room_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<&'a str>,
}

impl<'a> Request<'a> {
    pub(crate) fn new(id: &'a TransactionId, kind: Kind, body: Value) -> Self {
        Self {
            id: id.as_str(),
            kind,
            body,
            event_type: None,
            room_id: None,
            version: None,
        }
    }

    pub(crate) fn outgoing(id: &'a TransactionId, request: &'a AnyOutgoingRequest) -> Result<Self> {
        match request {
            AnyOutgoingRequest::KeysUpload(r) => {
                let mut body = Map::new();
                if let Some(keys) = &r.device_keys {
                    body.insert("device_keys".to_string(), to_value(keys)?);
                }
                if !r.one_time_keys.is_empty() {
                    body.insert("one_time_keys".to_string(), to_value(&r.one_time_keys)?);
                }
                if !r.fallback_keys.is_empty() {
                    body.insert("fallback_keys".to_string(), to_value(&r.fallback_keys)?);
                }
                Ok(Self::new(id, Kind::KeysUpload, Value::Object(body)))
            }
            AnyOutgoingRequest::KeysQuery(r) => {
                let mut body = Map::new();
                body.insert("device_keys".to_string(), to_value(&r.device_keys)?);
                if let Some(timeout) = r.timeout {
                    body.insert("timeout".to_string(), timeout_ms(timeout)?);
                }
                Ok(Self::new(id, Kind::KeysQuery, Value::Object(body)))
            }
            AnyOutgoingRequest::KeysClaim(r) => Self::claim(id, r),
            AnyOutgoingRequest::ToDeviceRequest(r) => Self::to_device(id, r),
            AnyOutgoingRequest::SignatureUpload(r) => {
                Ok(Self::new(id, Kind::SignatureUpload, to_value(&r.signed_keys)?))
            }
            AnyOutgoingRequest::RoomMessage(r) => Ok(Self {
                room_id: Some(r.room_id.as_str()),
                event_type: Some(r.content.event_type().to_string()),
                ..Self::new(id, Kind::RoomMessage, to_value(&r.content)?)
            }),
        }
    }

    pub(crate) fn to_device(id: &'a TransactionId, request: &ToDeviceRequest) -> Result<Self> {
        let mut body = Map::new();
        body.insert("messages".to_string(), to_value(&request.messages)?);
        Ok(Self {
            event_type: Some(request.event_type.to_string()),
            ..Self::new(id, Kind::ToDevice, Value::Object(body))
        })
    }

    pub(crate) fn claim(id: &'a TransactionId, request: &claim_keys::v3::Request) -> Result<Self> {
        let mut body = Map::new();
        body.insert("one_time_keys".to_string(), to_value(&request.one_time_keys)?);
        if let Some(timeout) = request.timeout {
            body.insert("timeout".to_string(), timeout_ms(timeout)?);
        }
        Ok(Self::new(id, Kind::KeysClaim, Value::Object(body)))
    }

    pub(crate) fn backup(
        id: &'a TransactionId,
        request: &'a matrix_sdk_crypto::types::requests::KeysBackupRequest,
    ) -> Result<Self> {
        let mut body = Map::new();
        body.insert("rooms".to_string(), to_value(&request.rooms)?);
        Ok(Self {
            version: Some(&request.version),
            ..Self::new(id, Kind::KeysBackup, Value::Object(body))
        })
    }
}

pub(crate) async fn acknowledge(
    machine: &OlmMachine,
    pending_reset: &mut PendingReset,
    id: &TransactionId,
    kind: u32,
    response: &str,
) -> Result<()> {
    let object = parse::<JsonObject>(response)?;
    if object.contains_key("errcode") {
        return Err(Code::InvalidJson);
    }
    let response = http::Response::new(response.as_bytes());
    macro_rules! acknowledge {
        ($variant:ident, $endpoint:ident) => {
            machine
                .mark_request_as_sent(
                    id,
                    AnyIncomingResponse::$variant(
                        &$endpoint::v3::Response::try_from_http_response(response)
                            .map_err(|_| Code::InvalidJson)?,
                    ),
                )
                .await
        };
    }

    match kind {
        n if n == Kind::KeysUpload as u32 => acknowledge!(KeysUpload, upload_keys),
        n if n == Kind::KeysQuery as u32 => acknowledge!(KeysQuery, get_keys),
        n if n == Kind::KeysClaim as u32 => acknowledge!(KeysClaim, claim_keys),
        n if n == Kind::ToDevice as u32 => acknowledge!(ToDevice, send_event_to_device),
        n if n == Kind::SignatureUpload as u32 => acknowledge!(SignatureUpload, upload_signatures),
        n if n == Kind::RoomMessage as u32 => acknowledge!(RoomMessage, send_message_event),
        n if n == Kind::KeysBackup as u32 => acknowledge!(KeysBackup, add_backup_keys),
        n if n == Kind::SigningKeysUpload as u32 => {
            let response = upload_signing_keys::v3::Response::try_from_http_response(response)
                .map_err(|_| Code::InvalidJson)?;
            commit_reset(pending_reset, id).await?;
            machine
                .mark_request_as_sent(id, AnyIncomingResponse::SigningKeysUpload(&response))
                .await
        }
        _ => return Err(Code::InvalidArgument),
    }
    .map_err(Code::from)
}
