//! Connection establishment: CONNECT/ACCEPT, OOB check, protocol and data
//! type negotiation, and authentication.

use bytes::Bytes;

use crate::config::{Config, ServiceMethod};
use crate::constants::{version, MarkerType, MessageType, PacketType};
use crate::error::{Error, Result};
use crate::messages::{AcceptMessage, AuthMessage, AuthPhase, ConnectMessage};
use crate::packet::{Packet as TnsPacket, PacketHeader};
use crate::protocol::response::parse_error_packet;

use super::results::ConnectionState;
use super::transport::Transport;

/// Run the whole handshake on a freshly opened stream.
pub(super) async fn perform(transport: &mut Transport, config: &Config) -> Result<()> {
    connect(transport, config).await?;
    if transport.server_info.protocol_version >= version::MIN_OOB_CHECK
        && transport.server_info.supports_oob
    {
        oob_check(transport).await?;
    }
    negotiate_protocol(transport).await?;
    negotiate_data_types(transport).await?;
    authenticate(transport, config).await
}

/// Send CONNECT and process ACCEPT (or REFUSE / REDIRECT / RESEND).
async fn connect(transport: &mut Transport, config: &Config) -> Result<()> {
    const MAX_RESENDS: u8 = 3;

    let (connect_packet, continuation) = ConnectMessage::from_config(config).build_with_continuation()?;
    send_connect(transport, &connect_packet, continuation.as_deref()).await?;

    let mut resends = 0u8;
    loop {
        let packet = transport.receive().await?;
        match PacketType::try_from(packet.packet_type) {
            Ok(PacketType::Accept) => {
                let length = u32::try_from(packet.payload.len() + crate::constants::PACKET_HEADER_SIZE)
                    .map_err(|_| Error::Protocol("ACCEPT packet too large".into()))?;
                let tns = TnsPacket::new(PacketHeader::new(PacketType::Accept, length), packet.payload);
                let accept = AcceptMessage::parse(&tns)?;
                transport.large_sdu = accept.uses_large_sdu();
                transport.server_info.protocol_version = accept.protocol_version;
                transport.server_info.supports_oob = accept.supports_oob;
                transport.sdu_size = u16::try_from(accept.sdu).unwrap_or(u16::MAX);
                transport.state = ConnectionState::Connected;
                return Ok(());
            }
            Ok(PacketType::Refuse) => {
                // Payload: user reason, system reason, data length, data
                let message = packet
                    .payload
                    .get(4..)
                    .map(|data| String::from_utf8_lossy(data).into_owned())
                    .filter(|s| !s.is_empty());
                return Err(Error::ConnectionRefused {
                    error_code: None,
                    message: Some(message.unwrap_or_else(|| "connection refused by server".into())),
                });
            }
            Ok(PacketType::Redirect) => {
                return Err(Error::ConnectionRedirect("redirect not implemented".to_string()));
            }
            Ok(PacketType::Resend) => {
                resends += 1;
                if resends > MAX_RESENDS {
                    return Err(Error::Protocol(
                        "server requested too many resends during connect".to_string(),
                    ));
                }
                send_connect(transport, &connect_packet, continuation.as_deref()).await?;
            }
            _ => {
                return Err(Error::Protocol(format!(
                    "unexpected packet type {} during connect",
                    packet.packet_type
                )))
            }
        }
    }
}

async fn send_connect(transport: &mut Transport, packet: &[u8], continuation: Option<&[u8]>) -> Result<()> {
    transport.send(packet).await?;
    if let Some(data) = continuation {
        transport.send(data).await?;
    }
    Ok(())
}

/// Out-of-band break check (protocol version 318+ with OOB support).
async fn oob_check(transport: &mut Transport) -> Result<()> {
    transport.send(&[0x21]).await?; // urgent byte "!"
    transport.send_marker(MarkerType::Reset as u8).await?;
    // The server answers with a RESET marker.
    let packet = transport.receive().await?;
    if !packet.is(PacketType::Marker) {
        tracing::debug!(packet_type = packet.packet_type, "unexpected OOB check response");
    }
    Ok(())
}

async fn negotiate_protocol(transport: &mut Transport) -> Result<()> {
    use crate::messages::ProtocolMessage;

    let mut message = ProtocolMessage::new();
    let request = message.build_request(transport.large_sdu)?;
    transport.send_request(&request).await?;
    let packet = transport.receive().await?;
    if !packet.is(PacketType::Data) {
        return Err(Error::Protocol("protocol negotiation failed".to_string()));
    }
    message.parse_response(&packet.payload, &mut transport.capabilities)?;
    if let Some(banner) = &message.server_banner {
        transport.server_info.banner.clone_from(banner);
    }
    transport.state = ConnectionState::ProtocolNegotiated;
    Ok(())
}

async fn negotiate_data_types(transport: &mut Transport) -> Result<()> {
    use crate::messages::DataTypesMessage;

    let request = DataTypesMessage::new().build_request(&transport.capabilities, transport.large_sdu)?;
    transport.send_request(&request).await?;
    let packet = transport.receive().await?;
    if !packet.is(PacketType::Data) {
        return Err(Error::Protocol("data types negotiation failed".to_string()));
    }
    transport.state = ConnectionState::DataTypesNegotiated;
    Ok(())
}

/// Run one authentication round trip.
async fn auth_round_trip(transport: &mut Transport, auth: &mut AuthMessage) -> Result<()> {
    let request = auth.build_request(&transport.capabilities, transport.large_sdu)?;
    transport.send_request(&request).await?;
    let payload: Bytes = transport.read_response(|payload, _| Ok(payload)).await?;
    if payload.get(2) == Some(&(MessageType::Error as u8)) {
        return Err(match parse_error_packet(payload, transport.ttc_field_version()) {
            Error::OracleError { code: 1017, .. } => Error::InvalidCredentials,
            e => e,
        });
    }
    auth.parse_response(&payload)
}

async fn authenticate(transport: &mut Transport, config: &Config) -> Result<()> {
    let service_name = match &config.service {
        ServiceMethod::ServiceName(name) | ServiceMethod::Sid(name) => name.as_str(),
    };
    let mut auth = AuthMessage::new(&config.username, config.password().expose_bytes(), service_name);

    let result = async {
        auth_round_trip(transport, &mut auth).await?;
        if auth.phase() == AuthPhase::Two {
            auth_round_trip(transport, &mut auth).await?;
        }
        if auth.is_complete() {
            Ok(())
        } else {
            Err(Error::AuthenticationFailed("authentication did not complete".to_string()))
        }
    }
    .await;
    auth.clear_password();
    result?;

    // Authentication used sequence numbers 1 and 2.
    transport.sequence_number = 2;
    transport.state = ConnectionState::Ready;
    Ok(())
}
