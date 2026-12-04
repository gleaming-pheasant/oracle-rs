//! Packet-level I/O for a connection.
//!
//! All packet framing lives here: building headers (2- or 4-byte length
//! depending on the negotiated SDU mode), reading packets, the BREAK/RESET
//! marker exchange after a server-side error, and assembling responses that
//! span several DATA packets.

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::capabilities::Capabilities;
use crate::constants::{data_flags, PacketType, PACKET_HEADER_SIZE};
use crate::error::{Error, Result};
use crate::protocol::response::parse_error_packet;
use crate::statement_cache::StatementCache;
use crate::transport::TlsOracleStream;

use super::results::{ConnectionState, ServerInfo};

/// Largest packet we accept. Oracle's maximum SDU is 2 MiB; anything larger is
/// a corrupt or hostile length field and must not drive an allocation.
const MAX_PACKET_SIZE: usize = 4 * 1024 * 1024;

const MARKER_BREAK: u8 = 1;
const MARKER_RESET: u8 = 2;

/// Plain TCP or TLS stream.
pub(super) enum OracleStream {
    Plain(TcpStream),
    Tls(Box<TlsOracleStream>),
}

impl OracleStream {
    async fn read_exact(&mut self, buf: &mut [u8]) -> std::io::Result<()> {
        match self {
            OracleStream::Plain(s) => s.read_exact(buf).await.map(drop),
            OracleStream::Tls(s) => s.read_exact(buf).await.map(drop),
        }
    }

    async fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        match self {
            OracleStream::Plain(s) => s.write_all(buf).await,
            OracleStream::Tls(s) => s.write_all(buf).await,
        }
    }

    async fn flush(&mut self) -> std::io::Result<()> {
        match self {
            OracleStream::Plain(s) => s.flush().await,
            OracleStream::Tls(s) => s.flush().await,
        }
    }
}

/// A received packet.
#[derive(Debug, Clone)]
pub(super) struct Packet {
    pub packet_type: u8,
    /// Everything after the 8-byte header
    pub payload: Bytes,
}

impl Packet {
    pub(super) fn is(&self, t: PacketType) -> bool {
        self.packet_type == t as u8
    }

    /// Marker type of a MARKER packet (payload `[1, 0, type]`).
    fn marker_type(&self) -> Option<u8> {
        self.payload.get(2).copied()
    }

    /// Data flags of a DATA packet.
    fn data_flags(&self) -> u16 {
        match (self.payload.first(), self.payload.get(1)) {
            (Some(&a), Some(&b)) => u16::from_be_bytes([a, b]),
            _ => 0,
        }
    }
}

/// Connection state guarded by the connection's mutex.
pub(super) struct Transport {
    pub stream: Option<OracleStream>,
    pub capabilities: Capabilities,
    pub state: ConnectionState,
    pub server_info: ServerInfo,
    pub sdu_size: u16,
    pub large_sdu: bool,
    /// Sequence number for TTC function messages (1..=255, wrapping)
    pub sequence_number: u8,
    pub statement_cache: Option<StatementCache>,
    /// Server cursors to close, sent piggybacked on the next request
    pub pending_close: Vec<u16>,
}

impl Transport {
    pub(super) fn new(stream: OracleStream, cache_size: usize) -> Self {
        Self {
            stream: Some(stream),
            capabilities: Capabilities::default(),
            state: ConnectionState::Connected,
            server_info: ServerInfo::default(),
            sdu_size: 8192,
            large_sdu: false,
            sequence_number: 0,
            statement_cache: (cache_size > 0).then(|| StatementCache::new(cache_size)),
            pending_close: Vec::new(),
        }
    }

    /// Next TTC sequence number (wraps from 255 to 1).
    pub(super) fn next_sequence_number(&mut self) -> u8 {
        self.sequence_number = self.sequence_number.wrapping_add(1).max(1);
        self.sequence_number
    }

    pub(super) fn ttc_field_version(&self) -> u8 {
        self.capabilities.ttc_field_version
    }

    /// Mark the connection unusable after an I/O or framing failure.
    fn fail<T>(&mut self, err: Error) -> Result<T> {
        if err.is_connection_error() {
            self.state = ConnectionState::Closed;
            self.stream = None;
        }
        Err(err)
    }

    /// Build a packet with a header appropriate for the negotiated SDU mode.
    pub(super) fn build_packet(large_sdu: bool, packet_type: PacketType, payload: &[u8]) -> Result<Vec<u8>> {
        let len = PACKET_HEADER_SIZE + payload.len();
        let mut packet = Vec::with_capacity(len);
        if large_sdu {
            let len = u32::try_from(len)
                .map_err(|_| Error::Protocol(format!("packet of {len} bytes is too large")))?;
            packet.extend_from_slice(&len.to_be_bytes());
        } else {
            let len = u16::try_from(len)
                .map_err(|_| Error::Protocol(format!("packet of {len} bytes is too large")))?;
            packet.extend_from_slice(&len.to_be_bytes());
            packet.extend_from_slice(&[0, 0]); // packet checksum
        }
        packet.push(packet_type as u8);
        packet.push(0); // flags
        packet.extend_from_slice(&[0, 0]); // header checksum
        packet.extend_from_slice(payload);
        Ok(packet)
    }

    /// Send pre-built bytes.
    pub(super) async fn send(&mut self, data: &[u8]) -> Result<()> {
        let Some(stream) = self.stream.as_mut() else {
            return Err(Error::ConnectionClosed);
        };
        let result = async {
            stream.write_all(data).await?;
            stream.flush().await
        }
        .await;
        match result {
            Ok(()) => Ok(()),
            Err(e) => self.fail(e.into()),
        }
    }

    /// Send a DATA payload (starting with its data flags), splitting it into as
    /// many packets as the SDU requires. Continuation packets carry zero data flags.
    pub(super) async fn send_data(&mut self, payload: &[u8]) -> Result<()> {
        let max_chunk = usize::from(self.sdu_size).saturating_sub(PACKET_HEADER_SIZE + 2).max(1);
        let (flags, mut rest) = payload.split_at(payload.len().min(2));
        let mut out = Vec::with_capacity(payload.len() + 16);
        let mut first = true;
        while first || !rest.is_empty() {
            let (chunk, tail) = rest.split_at(rest.len().min(max_chunk));
            let mut body = Vec::with_capacity(chunk.len() + 2);
            body.extend_from_slice(if first { flags } else { &[0, 0] });
            body.extend_from_slice(chunk);
            out.extend_from_slice(&Self::build_packet(self.large_sdu, PacketType::Data, &body)?);
            rest = tail;
            first = false;
        }
        self.send(&out).await
    }

    /// Send a complete request packet built by one of the message builders.
    ///
    /// The builders' own headers are discarded and the payload is re-framed
    /// here, so the header always matches the negotiated SDU mode and requests
    /// larger than the SDU are split across packets.
    pub(super) async fn send_request(&mut self, packet: &[u8]) -> Result<()> {
        let payload = packet.get(PACKET_HEADER_SIZE..).ok_or(Error::PacketTooShort {
            expected: PACKET_HEADER_SIZE,
            actual: packet.len(),
        })?;
        self.send_data(payload).await
    }

    /// Queue a server cursor to be closed with the next request.
    pub(super) fn close_cursor_later(&mut self, cursor_id: u16) {
        if cursor_id != 0 && !self.pending_close.contains(&cursor_id) {
            self.pending_close.push(cursor_id);
        }
    }

    /// Send a TTC function call.
    ///
    /// `build` receives the sequence number to use and returns a complete
    /// request packet from one of the message builders. Cursors queued with
    /// [`close_cursor_later`](Self::close_cursor_later) are closed by a
    /// piggyback message sent in front of the call.
    pub(super) async fn send_call(
        &mut self,
        build: impl FnOnce(&Self, u8) -> Result<Bytes>,
    ) -> Result<()> {
        let piggyback = self.close_cursors_piggyback()?;
        let seq = self.next_sequence_number();
        let packet = build(self, seq)?;
        let body = packet.get(PACKET_HEADER_SIZE..).ok_or(Error::PacketTooShort {
            expected: PACKET_HEADER_SIZE,
            actual: packet.len(),
        })?;
        match piggyback {
            None => self.send_data(body).await,
            Some(piggyback) => {
                let (flags, message) = body.split_at(body.len().min(2));
                let mut payload = Vec::with_capacity(body.len() + piggyback.len());
                payload.extend_from_slice(flags);
                payload.extend_from_slice(&piggyback);
                payload.extend_from_slice(message);
                self.send_data(&payload).await
            }
        }
    }

    /// Send a TTC function call and parse its response.
    pub(super) async fn call<T>(
        &mut self,
        build: impl FnOnce(&Self, u8) -> Result<Bytes>,
        parse: impl FnMut(Bytes, u8) -> Result<T>,
    ) -> Result<T> {
        self.send_call(build).await?;
        self.read_response(parse).await
    }

    /// The CLOSE_CURSORS piggyback message for queued cursors, if any.
    fn close_cursors_piggyback(&mut self) -> Result<Option<Vec<u8>>> {
        use crate::buffer::WriteBuffer;
        use crate::constants::{ccap_value, FunctionCode, MessageType};

        if self.pending_close.is_empty() {
            return Ok(None);
        }
        let cursors = std::mem::take(&mut self.pending_close);
        let mut buf = WriteBuffer::new();
        buf.write_u8(MessageType::Piggyback as u8)?;
        buf.write_u8(FunctionCode::CloseCursors as u8)?;
        let seq = self.next_sequence_number();
        buf.write_u8(seq)?;
        if self.ttc_field_version() >= ccap_value::FIELD_VERSION_23_1_EXT_1 {
            buf.write_ub8(0)?; // token number
        }
        buf.write_u8(1)?; // pointer
        buf.write_ub4(u32::try_from(cursors.len()).unwrap_or(u32::MAX))?;
        for id in cursors {
            buf.write_ub4(u32::from(id))?;
        }
        Ok(Some(buf.freeze().to_vec()))
    }

    /// Send a MARKER packet.
    pub(super) async fn send_marker(&mut self, marker_type: u8) -> Result<()> {
        let packet = Self::build_packet(self.large_sdu, PacketType::Marker, &[1, 0, marker_type])?;
        self.send(&packet).await
    }

    /// Read one packet.
    pub(super) async fn receive(&mut self) -> Result<Packet> {
        let large_sdu = self.large_sdu;
        let Some(stream) = self.stream.as_mut() else {
            return Err(Error::ConnectionClosed);
        };
        let result: Result<Packet> = async {
            let mut header = [0u8; PACKET_HEADER_SIZE];
            stream.read_exact(&mut header).await?;
            let len = if large_sdu {
                u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize
            } else {
                usize::from(u16::from_be_bytes([header[0], header[1]]))
            };
            if !(PACKET_HEADER_SIZE..=MAX_PACKET_SIZE).contains(&len) {
                return Err(Error::ConnectionClosedByServer(format!(
                    "invalid packet length {len} received"
                )));
            }
            let mut payload = vec![0u8; len - PACKET_HEADER_SIZE];
            stream.read_exact(&mut payload).await?;
            Ok(Packet {
                packet_type: header[4],
                payload: Bytes::from(payload),
            })
        }
        .await;
        match result {
            Ok(p) => Ok(p),
            Err(e) => self.fail(e),
        }
    }

    /// Complete the BREAK/RESET exchange after the server sent a BREAK marker,
    /// and return the error the server reports for the failed call.
    ///
    /// Mirrors python-oracledb's `Protocol._reset`.
    async fn reset_and_read_error(&mut self) -> Error {
        let result: Result<Error> = async {
            self.send_marker(MARKER_RESET).await?;
            // Discard everything up to the server's RESET marker.
            loop {
                let packet = self.receive().await?;
                if packet.is(PacketType::Marker) && packet.marker_type() == Some(MARKER_RESET) {
                    break;
                }
            }
            // Skip any further markers; the next DATA packet holds the error.
            loop {
                let packet = self.receive().await?;
                if packet.is(PacketType::Marker) {
                    continue;
                }
                if !packet.is(PacketType::Data) {
                    return Ok(Error::Protocol(format!(
                        "unexpected packet type {} after reset",
                        packet.packet_type
                    )));
                }
                // The error may itself span packets.
                let ttc = self.ttc_field_version();
                let mut payload = BytesMut::from(&packet.payload[..]);
                loop {
                    match parse_error_packet(Bytes::copy_from_slice(&payload), ttc) {
                        Error::BufferUnderflow { .. } => {}
                        e => return Ok(e),
                    }
                    let next = self.receive().await?;
                    if next.is(PacketType::Data) {
                        payload.extend_from_slice(next.payload.get(2..).unwrap_or_default());
                    }
                }
            }
        }
        .await;
        match result {
            Ok(e) | Err(e) => {
                if e.is_connection_error() {
                    self.state = ConnectionState::Closed;
                    self.stream = None;
                }
                e
            }
        }
    }

    /// Accumulate DATA packets starting with `first` until `parse` succeeds.
    ///
    /// `parse` must return [`Error::BufferUnderflow`] when the response is
    /// incomplete. Each retry parses the whole accumulated payload again.
    ///
    /// Parsers stop at the message that ends the call (usually the ERROR
    /// message carrying the call status). Servers that support explicit
    /// end-of-response may still send the END_OF_RESPONSE message in a later
    /// packet; that packet is read here so it cannot be mistaken for the
    /// response to the next request.
    async fn assemble<T>(
        &mut self,
        first: Packet,
        mut parse: impl FnMut(Bytes, u8) -> Result<T>,
    ) -> Result<T> {
        let ttc = self.ttc_field_version();
        let mut last = first.clone();
        let payload = first.payload;
        let mut joined: Option<BytesMut> = None;
        let result = loop {
            let current = joined.as_ref().map_or_else(|| payload.clone(), |b| Bytes::copy_from_slice(b));
            match parse(current, ttc) {
                Err(Error::BufferUnderflow { .. }) if !self.is_last_packet(&last) => {}
                other => break other,
            }
            let packet = self.receive().await?;
            if packet.is(PacketType::Marker) {
                if packet.marker_type() == Some(MARKER_BREAK) {
                    return Err(self.reset_and_read_error().await);
                }
                continue;
            }
            if !packet.is(PacketType::Data) {
                return self.fail(Error::Protocol(format!(
                    "unexpected packet type {} within a response",
                    packet.packet_type
                )));
            }
            let buf = joined.get_or_insert_with(|| BytesMut::from(&payload[..]));
            buf.extend_from_slice(packet.payload.get(2..).unwrap_or_default());
            last = packet;
        };
        if matches!(&result, Err(e) if e.is_connection_error()) {
            return result;
        }

        if self.capabilities.supports_end_of_response {
            // Drain until the server's END_OF_RESPONSE so the stream stays in step.
            while !self.is_last_packet(&last) {
                let packet = self.receive().await?;
                if packet.is(PacketType::Marker) && packet.marker_type() == Some(MARKER_BREAK) {
                    return Err(self.reset_and_read_error().await);
                }
                last = packet;
            }
        } else if matches!(&result, Err(e) if !matches!(e, Error::OracleError { .. })) {
            // Without end-of-response support there is no way to tell whether
            // packets of an unparseable response are still in flight.
            self.state = ConnectionState::Closed;
            self.stream = None;
        }
        result
    }

    /// Whether `packet` is the last one of a response.
    fn is_last_packet(&self, packet: &Packet) -> bool {
        if packet.data_flags() & (data_flags::END_OF_RESPONSE | data_flags::EOF) != 0 {
            return true;
        }
        if self.capabilities.supports_end_of_response {
            packet.payload.len() > 2 && packet.payload.last() == Some(&crate::protocol::response::msg::END_OF_RESPONSE)
        } else {
            // Without explicit end-of-response, a complete parse is the only signal.
            false
        }
    }

    /// Read a complete TTC response and parse it.
    ///
    /// Handles the server's BREAK marker (sent when a call fails) by running the
    /// reset protocol and returning the Oracle error, and responses that span
    /// several packets.
    pub(super) async fn read_response<T>(
        &mut self,
        parse: impl FnMut(Bytes, u8) -> Result<T>,
    ) -> Result<T> {
        let packet = self.receive().await?;
        if packet.is(PacketType::Marker) {
            return Err(self.reset_and_read_error().await);
        }
        if !packet.is(PacketType::Data) {
            return self.fail(Error::Protocol(format!(
                "expected a DATA packet, got packet type {}",
                packet.packet_type
            )));
        }
        let result = self.assemble(packet, parse).await;
        if let Err(e) = &result {
            if !matches!(e, Error::OracleError { .. }) {
                tracing::debug!("response parse failed: {e}");
            }
        }
        result
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn marker_header_respects_large_sdu() {
        let small = Transport::build_packet(false, PacketType::Marker, &[1, 0, 2]).unwrap_or_default();
        assert_eq!(&small[..4], &[0, 11, 0, 0]);
        let large = Transport::build_packet(true, PacketType::Marker, &[1, 0, 2]).unwrap_or_default();
        assert_eq!(&large[..4], &[0, 0, 0, 11]);
        assert_eq!(large[4], PacketType::Marker as u8);
    }
}
