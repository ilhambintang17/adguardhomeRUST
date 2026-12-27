//! Linux IPSET netfilter wire protocol and backend tests.

use std::{
    io,
    net::IpAddr,
    os::fd::AsRawFd,
    sync::{Mutex, PoisonError},
};

use agh_base::{Error, error::join_all};
use nix::{
    sys::socket::{
        AddressFamily, MsgFlags, NetlinkAddr, SockFlag, SockProtocol, SockType, bind, recvfrom,
        sendto, socket,
    },
    unistd::close,
};

use crate::ipset::{IpSetBackend, IpSetFamily, IpSetProperties};

const IPSET_SUBSYSTEM: u16 = 6;
const IPSET_PROTOCOL: u8 = 6;
const CMD_LIST: u16 = 7;
const CMD_ADD: u16 = 9;
const CMD_HEADER: u16 = 12;

const NLM_F_REQUEST: u16 = 0x0001;
const NLM_F_ACK: u16 = 0x0004;
const NLM_F_DUMP: u16 = 0x0300;
const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLA_F_NESTED: u16 = 0x8000;
const NLA_F_NET_BYTEORDER: u16 = 0x4000;

#[derive(Clone, Debug, Eq, PartialEq)]
struct Attribute {
    kind: u16,
    nested: bool,
    data: Vec<u8>,
    children: Vec<Self>,
}

fn append_attribute(output: &mut Vec<u8>, kind: u16, data: &[u8], flags: u16) -> Result<(), Error> {
    let length = data
        .len()
        .checked_add(4)
        .and_then(|length| u16::try_from(length).ok())
        .ok_or_else(|| Error::msg("netfilter attribute exceeds u16 length"))?;
    output.extend_from_slice(&length.to_ne_bytes());
    output.extend_from_slice(&(kind | flags).to_ne_bytes());
    output.extend_from_slice(data);
    while output.len() % 4 != 0 {
        output.push(0);
    }
    Ok(())
}

fn append_nested_attribute(output: &mut Vec<u8>, kind: u16, children: &[u8]) -> Result<(), Error> {
    append_attribute(output, kind, children, NLA_F_NESTED)
}

fn encode_message(
    family: IpSetFamily,
    command: u16,
    flags: u16,
    sequence: u32,
    attrs: &[u8],
) -> Result<Vec<u8>, Error> {
    let length = 20usize
        .checked_add(attrs.len())
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| Error::msg("netfilter message exceeds u32 length"))?;
    let family = match family {
        IpSetFamily::Ipv4 => 2,
        IpSetFamily::Ipv6 => 10,
    };
    let mut result = Vec::with_capacity(length as usize);
    result.extend_from_slice(&length.to_ne_bytes());
    result.extend_from_slice(&((IPSET_SUBSYSTEM << 8) | command).to_ne_bytes());
    result.extend_from_slice(&flags.to_ne_bytes());
    result.extend_from_slice(&sequence.to_ne_bytes());
    result.extend_from_slice(&0u32.to_ne_bytes());
    result.extend_from_slice(&[family, 0, 0, 0]);
    result.extend_from_slice(attrs);
    Ok(result)
}

fn encode_protocol_and_name(name: Option<&str>) -> Result<Vec<u8>, Error> {
    let mut attrs = Vec::new();
    append_attribute(&mut attrs, 1, &[IPSET_PROTOCOL], 0)?;
    if let Some(name) = name {
        let mut bytes = name.as_bytes().to_vec();
        bytes.push(0);
        append_attribute(&mut attrs, 2, &bytes, 0)?;
    }
    Ok(attrs)
}

fn encode_list_request(family: IpSetFamily, sequence: u32) -> Result<Vec<u8>, Error> {
    let attrs = encode_protocol_and_name(None)?;
    encode_message(
        family,
        CMD_LIST,
        NLM_F_REQUEST | NLM_F_DUMP,
        sequence,
        &attrs,
    )
}

fn encode_header_request(family: IpSetFamily, name: &str, sequence: u32) -> Result<Vec<u8>, Error> {
    let attrs = encode_protocol_and_name(Some(name))?;
    encode_message(family, CMD_HEADER, NLM_F_REQUEST, sequence, &attrs)
}

fn encode_add_request(
    family: IpSetFamily,
    name: &str,
    ips: &[IpAddr],
    sequence: u32,
) -> Result<Vec<u8>, Error> {
    let mut attrs = encode_protocol_and_name(Some(name))?;
    let mut entries = Vec::new();
    for (index, ip) in ips.iter().enumerate() {
        let mut entry = Vec::new();
        let mut address = Vec::new();
        let (kind, bytes) = match ip {
            IpAddr::V4(ip) => (1, ip.octets().to_vec()),
            IpAddr::V6(ip) => (2, ip.octets().to_vec()),
        };
        append_attribute(&mut address, kind, &bytes, NLA_F_NET_BYTEORDER)?;
        append_nested_attribute(&mut entry, 1, &address)?;
        let line_number =
            u32::try_from(index).map_err(|_| Error::msg("ipset entry index exceeds u32"))?;
        append_attribute(
            &mut entry,
            9,
            &line_number.to_be_bytes(),
            NLA_F_NET_BYTEORDER,
        )?;
        append_nested_attribute(&mut entries, 7, &entry)?;
    }
    append_nested_attribute(&mut attrs, 8, &entries)?;
    append_attribute(&mut attrs, 9, &0u32.to_be_bytes(), NLA_F_NET_BYTEORDER)?;
    encode_message(family, CMD_ADD, NLM_F_REQUEST | NLM_F_ACK, sequence, &attrs)
}

fn decode_attributes(mut data: &[u8]) -> Result<Vec<Attribute>, Error> {
    let mut attrs = Vec::new();
    while !data.is_empty() {
        if data.len() < 4 {
            return Err(Error::msg("short netfilter attribute header"));
        }
        let length = u16::from_ne_bytes([data[0], data[1]]) as usize;
        if length < 4 || length > data.len() {
            return Err(Error::msg("invalid netfilter attribute length"));
        }
        let raw_kind = u16::from_ne_bytes([data[2], data[3]]);
        let nested = raw_kind & NLA_F_NESTED != 0;
        let network_byte_order = raw_kind & NLA_F_NET_BYTEORDER != 0;
        if nested && network_byte_order {
            return Err(Error::msg(
                "netfilter attribute cannot be both nested and network byte order",
            ));
        }
        let payload = &data[4..length];
        let children = if nested {
            decode_attributes(payload)?
        } else {
            Vec::new()
        };
        attrs.push(Attribute {
            kind: raw_kind & !(NLA_F_NESTED | NLA_F_NET_BYTEORDER),
            nested,
            data: payload.to_vec(),
            children,
        });
        let aligned = (length + 3) & !3;
        if aligned > data.len() {
            return Err(Error::msg("truncated netfilter attribute padding"));
        }
        data = &data[aligned..];
    }
    Ok(attrs)
}

fn decode_message<'a>(
    message: &'a [u8],
    expected_command: u16,
    sequence: u32,
) -> Result<&'a [u8], Error> {
    if message.len() < 20 {
        return Err(Error::msg("short netfilter message"));
    }
    let length = u32::from_ne_bytes([message[0], message[1], message[2], message[3]]) as usize;
    if !(20..=message.len()).contains(&length) {
        return Err(Error::msg("invalid netfilter message length"));
    }
    let kind = u16::from_ne_bytes([message[4], message[5]]);
    if kind == NLMSG_ERROR {
        return Err(Error::msg("unexpected netlink error response"));
    }
    let expected_type = (IPSET_SUBSYSTEM << 8) | expected_command;
    if kind != expected_type {
        return Err(Error::msg(format!(
            "unexpected netfilter message type {kind:#06x}"
        )));
    }
    let actual_sequence = u32::from_ne_bytes([message[8], message[9], message[10], message[11]]);
    if actual_sequence != sequence {
        return Err(Error::msg(format!(
            "unexpected netlink sequence {actual_sequence}, wanted {sequence}"
        )));
    }
    Ok(&message[20..length])
}

fn parse_family(value: u8) -> Option<IpSetFamily> {
    match value {
        2 => Some(IpSetFamily::Ipv4),
        10 => Some(IpSetFamily::Ipv6),
        _ => None,
    }
}

fn set_properties(attrs: &[Attribute]) -> IpSetProperties {
    let mut set = IpSetProperties {
        name: String::new(),
        type_name: String::new(),
        family: None,
        is_persistent: true,
    };
    for attr in attrs {
        match attr.kind {
            2 => {
                set.name = String::from_utf8_lossy(&attr.data)
                    .trim_end_matches('\0')
                    .to_owned()
            }
            3 => {
                set.type_name = String::from_utf8_lossy(&attr.data)
                    .trim_end_matches('\0')
                    .to_owned();
            }
            5 => set.family = attr.data.first().copied().and_then(parse_family),
            7 if attr.nested => {
                for child in &attr.children {
                    if child.kind == 6 && child.data.len() == 4 {
                        let timeout = u32::from_be_bytes([
                            child.data[0],
                            child.data[1],
                            child.data[2],
                            child.data[3],
                        ]);
                        set.is_persistent = timeout == 0;
                    }
                }
            }
            _ => {}
        }
    }
    set
}

fn decode_list_response(message: &[u8], sequence: u32) -> Result<Vec<IpSetProperties>, Error> {
    let attrs = decode_attributes(decode_message(message, CMD_LIST, sequence)?)?;
    Ok(vec![set_properties(&attrs)])
}

fn decode_header_response(
    message: &[u8],
    sequence: u32,
    name: &str,
) -> Result<Option<IpSetProperties>, Error> {
    let attrs = decode_attributes(decode_message(message, CMD_HEADER, sequence)?)?;
    let mut set = set_properties(&attrs);
    set.name = name.to_owned();
    set.is_persistent = false;
    Ok(Some(set))
}

#[derive(Clone, Copy)]
enum ResponseMode {
    Dump,
    Single,
    Acknowledgement,
}

struct SocketState {
    fd: Option<std::os::fd::OwnedFd>,
    sequence: u32,
}

struct NetlinkSocket {
    family: IpSetFamily,
    state: Mutex<SocketState>,
}

impl NetlinkSocket {
    fn connect(family: IpSetFamily) -> Result<Self, Error> {
        let fd = socket(
            AddressFamily::Netlink,
            SockType::Raw,
            SockFlag::empty(),
            SockProtocol::NetlinkNetFilter,
        )
        .map_err(Error::new)?;
        bind(fd.as_raw_fd(), &NetlinkAddr::new(0, 0)).map_err(Error::new)?;
        Ok(Self {
            family,
            state: Mutex::new(SocketState {
                fd: Some(fd),
                sequence: 0,
            }),
        })
    }

    fn transact<F>(&self, make_request: F, mode: ResponseMode) -> Result<Vec<Vec<u8>>, Error>
    where
        F: FnOnce(u32) -> Result<Vec<u8>, Error>,
    {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let fd = state
            .fd
            .as_ref()
            .ok_or_else(|| Error::msg("netfilter socket is closed"))?
            .as_raw_fd();
        state.sequence = state.sequence.wrapping_add(1);
        let sequence = state.sequence;
        let request = make_request(sequence)?;
        let sent = sendto(fd, &request, &NetlinkAddr::new(0, 0), MsgFlags::empty())
            .map_err(|err| Error::msg(err.to_string()))?;
        if sent != request.len() {
            return Err(Error::msg("short netfilter request write"));
        }

        let mut responses = Vec::new();
        loop {
            let mut buffer = vec![0; 65_536];
            let (received, _) = recvfrom::<NetlinkAddr>(fd, &mut buffer)
                .map_err(|err| Error::msg(err.to_string()))?;
            if received == 0 {
                return Err(Error::msg("empty netfilter response datagram"));
            }
            buffer.truncate(received);
            let mut offset = 0usize;
            let mut complete = false;
            while offset < buffer.len() {
                if buffer.len() - offset < 16 {
                    return Err(Error::msg("short netlink response header"));
                }
                let length = u32::from_ne_bytes([
                    buffer[offset],
                    buffer[offset + 1],
                    buffer[offset + 2],
                    buffer[offset + 3],
                ]) as usize;
                if length < 16 || length > buffer.len() - offset {
                    return Err(Error::msg("invalid netlink response length"));
                }
                let kind = u16::from_ne_bytes([buffer[offset + 4], buffer[offset + 5]]);
                let response_sequence = u32::from_ne_bytes([
                    buffer[offset + 8],
                    buffer[offset + 9],
                    buffer[offset + 10],
                    buffer[offset + 11],
                ]);
                if response_sequence == sequence {
                    match kind {
                        NLMSG_ERROR => {
                            if length < 20 {
                                return Err(Error::msg("short netlink error response"));
                            }
                            let code = i32::from_ne_bytes([
                                buffer[offset + 16],
                                buffer[offset + 17],
                                buffer[offset + 18],
                                buffer[offset + 19],
                            ]);
                            if code != 0 {
                                let errno = code.checked_neg().unwrap_or(code);
                                return Err(Error::msg(
                                    io::Error::from_raw_os_error(errno).to_string(),
                                ));
                            }
                            if matches!(mode, ResponseMode::Acknowledgement) {
                                complete = true;
                            }
                        }
                        NLMSG_DONE => {
                            if length >= 20 {
                                let code = i32::from_ne_bytes([
                                    buffer[offset + 16],
                                    buffer[offset + 17],
                                    buffer[offset + 18],
                                    buffer[offset + 19],
                                ]);
                                if code < 0 {
                                    return Err(Error::msg(
                                        io::Error::from_raw_os_error(
                                            code.checked_neg().unwrap_or(code),
                                        )
                                        .to_string(),
                                    ));
                                }
                            }
                            complete = true;
                        }
                        _ => {
                            responses.push(buffer[offset..offset + length].to_vec());
                            if matches!(mode, ResponseMode::Single) {
                                complete = true;
                            }
                        }
                    }
                }
                let aligned = (length + 3) & !3;
                if aligned > buffer.len() - offset {
                    if offset + length == buffer.len() {
                        offset = buffer.len();
                    } else {
                        return Err(Error::msg("truncated netlink message padding"));
                    }
                } else {
                    offset += aligned;
                }
                if complete {
                    break;
                }
            }
            if complete {
                break;
            }
        }
        Ok(responses)
    }

    fn close(&self) -> Result<(), Error> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match state.fd.take() {
            Some(fd) => close(fd).map_err(|err| Error::msg(err.to_string())),
            None => Ok(()),
        }
    }
}

trait IpSetConnection: Send + Sync {
    fn list_all(&self) -> Result<Vec<IpSetProperties>, Error>;
    fn header(&self, name: &str) -> Result<Option<IpSetProperties>, Error>;
    fn add(&self, name: &str, ips: &[IpAddr]) -> Result<(), Error>;
    fn close(&self) -> Result<(), Error>;
}

struct NetlinkIpSetConnection(NetlinkSocket);

impl NetlinkIpSetConnection {
    fn connect(family: IpSetFamily) -> Result<Self, Error> {
        NetlinkSocket::connect(family).map(Self)
    }
}

impl IpSetConnection for NetlinkIpSetConnection {
    fn list_all(&self) -> Result<Vec<IpSetProperties>, Error> {
        let messages = self.0.transact(
            |sequence| encode_list_request(self.0.family, sequence),
            ResponseMode::Dump,
        )?;
        let mut sets = Vec::new();
        for (index, message) in messages.iter().enumerate() {
            let mut decoded = decode_list_response(message, message_sequence(message)?)
                .map_err(|err| err.context(format!("unmarshaling netlink msg at index {index}")))?;
            sets.append(&mut decoded);
        }
        Ok(sets)
    }

    fn header(&self, name: &str) -> Result<Option<IpSetProperties>, Error> {
        let messages = self.0.transact(
            |sequence| encode_header_request(self.0.family, name, sequence),
            ResponseMode::Single,
        )?;
        let Some(message) = messages.first() else {
            return Ok(None);
        };
        decode_header_response(message, message_sequence(message)?, name)
    }

    fn add(&self, name: &str, ips: &[IpAddr]) -> Result<(), Error> {
        self.0.transact(
            |sequence| encode_add_request(self.0.family, name, ips, sequence),
            ResponseMode::Acknowledgement,
        )?;
        Ok(())
    }

    fn close(&self) -> Result<(), Error> {
        self.0.close()
    }
}

fn message_sequence(message: &[u8]) -> Result<u32, Error> {
    if message.len() < 12 {
        return Err(Error::msg("short netlink message header"));
    }
    Ok(u32::from_ne_bytes([
        message[8],
        message[9],
        message[10],
        message[11],
    ]))
}

/// Linux implementation of [`IpSetBackend`] using two netfilter sockets.
pub struct LinuxIpSetBackend {
    ipv4: Box<dyn IpSetConnection>,
    ipv6: Box<dyn IpSetConnection>,
}

impl LinuxIpSetBackend {
    /// Opens IPv4 and IPv6 netfilter/IPSET connections.
    pub fn connect() -> Result<Self, Error> {
        let ipv4 = NetlinkIpSetConnection::connect(IpSetFamily::Ipv4)
            .map_err(|err| err.context("dialing v4"))?;
        let ipv6 = NetlinkIpSetConnection::connect(IpSetFamily::Ipv6)
            .map_err(|err| err.context("dialing v6"))?;
        Ok(Self {
            ipv4: Box::new(ipv4),
            ipv6: Box::new(ipv6),
        })
    }

    #[cfg(test)]
    fn from_connections(ipv4: Box<dyn IpSetConnection>, ipv6: Box<dyn IpSetConnection>) -> Self {
        Self { ipv4, ipv6 }
    }
}

impl IpSetBackend for LinuxIpSetBackend {
    fn list_all(&self) -> Result<Vec<IpSetProperties>, Error> {
        self.ipv4.list_all()
    }

    fn header(&self, name: &str) -> Result<Option<IpSetProperties>, Error> {
        self.ipv4.header(name)
    }

    fn add(&self, set: &IpSetProperties, ips: &[IpAddr]) -> Result<(), Error> {
        match set.family {
            Some(IpSetFamily::Ipv4) => self.ipv4.add(&set.name, ips),
            Some(IpSetFamily::Ipv6) => self.ipv6.add(&set.name, ips),
            None => Err(Error::msg(format!(
                "{} {:?} unexpected family",
                set.name, set.type_name
            ))),
        }
    }

    fn close(&self) -> Result<(), Error> {
        let mut errors = Vec::new();
        if let Err(err) = self.ipv4.close() {
            errors.push(err);
        }
        if let Err(err) = self.ipv6.close() {
            errors.push(err);
        }
        join_all(errors).map_err(|err| err.context("closing ipsets"))
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        sync::{Arc, Mutex},
    };

    use agh_base::Error;

    use super::{
        IpSetConnection, LinuxIpSetBackend, NLA_F_NESTED, NLA_F_NET_BYTEORDER,
        decode_attributes, decode_header_response, decode_list_response, encode_add_request,
        encode_header_request, encode_list_request,
    };
    use crate::ipset::{IpSetBackend, IpSetFamily, IpSetProperties};

    fn properties(name: &str, family: Option<IpSetFamily>, is_persistent: bool) -> IpSetProperties {
        IpSetProperties {
            name: name.to_owned(),
            type_name: "hash:ip".to_owned(),
            family,
            is_persistent,
        }
    }

    fn attr(kind: u16, data: &[u8], nested: bool, network_order: bool) -> Vec<u8> {
        let mut result = Vec::new();
        let length = (4 + data.len()) as u16;
        result.extend_from_slice(&length.to_ne_bytes());
        let flags = (if nested { 0x8000 } else { 0 }) | (if network_order { 0x4000 } else { 0 });
        result.extend_from_slice(&(kind | flags).to_ne_bytes());
        result.extend_from_slice(data);
        while result.len() % 4 != 0 {
            result.push(0);
        }
        result
    }

    fn response(command: u16, family: u8, sequence: u32, attrs: &[u8]) -> Vec<u8> {
        let mut result = Vec::new();
        let length = 20 + attrs.len();
        result.extend_from_slice(&(length as u32).to_ne_bytes());
        result.extend_from_slice(&(0x0600 | command).to_ne_bytes());
        result.extend_from_slice(&0u16.to_ne_bytes());
        result.extend_from_slice(&sequence.to_ne_bytes());
        result.extend_from_slice(&0u32.to_ne_bytes());
        result.extend_from_slice(&[family, 0, 0, 0]);
        result.extend_from_slice(attrs);
        result
    }

    #[test]
    fn attribute_decoder_rejects_nested_network_order_flag_combination() -> Result<(), Error> {
        let child = attr(1, &[192, 0, 2, 1], false, true);
        let invalid = attr(
            7 | NLA_F_NESTED | NLA_F_NET_BYTEORDER,
            &child,
            false,
            false,
        );

        assert!(
            decode_attributes(&invalid).is_err(),
            "Go's netfilter decoder rejects nested plus network byte-order flags"
        );
        Ok(())
    }

    #[test]
    fn list_request_matches_go_netfilter_wire_encoding() -> Result<(), Error> {
        let request = encode_list_request(IpSetFamily::Ipv4, 1)?;
        assert_eq!(
            request,
            [
                0x1c, 0, 0, 0, 0x07, 0x06, 0x01, 0x03, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 5, 0, 1,
                0, 6, 0, 0, 0,
            ]
        );
        Ok(())
    }

    #[test]
    fn header_request_matches_go_netfilter_wire_encoding() -> Result<(), Error> {
        let request = encode_header_request(IpSetFamily::Ipv4, "v4set", 2)?;
        assert_eq!(
            request,
            [
                0x28, 0, 0, 0, 0x0c, 0x06, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 5, 0, 1, 0, 6,
                0, 0, 0, 10, 0, 2, 0, b'v', b'4', b's', b'e', b't', 0, 0, 0,
            ]
        );
        Ok(())
    }

    #[test]
    fn add_requests_encode_go_nested_ipv4_and_ipv6_entries() -> Result<(), Error> {
        let v4 = encode_add_request(
            IpSetFamily::Ipv4,
            "v4set",
            &[IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))],
            1,
        )?;
        assert_eq!(
            v4,
            [
                0x4c, 0, 0, 0, 0x09, 0x06, 5, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 5, 0, 1, 0, 6,
                0, 0, 0, 10, 0, 2, 0, b'v', b'4', b's', b'e', b't', 0, 0, 0, 28, 0, 8, 0x80, 24, 0,
                7, 0x80, 12, 0, 1, 0x80, 8, 0, 1, 0x40, 192, 0, 2, 1, 8, 0, 9, 0x40, 0, 0, 0, 0, 8,
                0, 9, 0x40, 0, 0, 0, 0,
            ]
        );

        let v6 = encode_add_request(
            IpSetFamily::Ipv6,
            "v6set",
            &[IpAddr::V6(Ipv6Addr::LOCALHOST)],
            2,
        )?;
        assert_eq!(&v6[16..20], &[10, 0, 0, 0]);
        assert!(v6.windows(2).any(|pair| pair == [2, 0x40]));
        Ok(())
    }

    #[test]
    fn list_response_decodes_family_timeout_and_set_properties() -> Result<(), Error> {
        let mut attrs = Vec::new();
        attrs.extend(attr(2, b"v4set\0", false, false));
        attrs.extend(attr(3, b"hash:ip\0", false, false));
        attrs.extend(attr(5, &[2], false, false));
        attrs.extend(attr(
            7,
            &attr(6, &0u32.to_be_bytes(), false, true),
            true,
            false,
        ));
        let sets = decode_list_response(&response(7, 2, 3, &attrs), 3)?;
        assert_eq!(sets, [properties("v4set", Some(IpSetFamily::Ipv4), true)]);

        let mut attrs = Vec::new();
        attrs.extend(attr(2, b"v6set\0", false, false));
        attrs.extend(attr(3, b"hash:ip\0", false, false));
        attrs.extend(attr(5, &[10], false, false));
        attrs.extend(attr(
            7,
            &attr(6, &30u32.to_be_bytes(), false, true),
            true,
            false,
        ));
        let sets = decode_list_response(&response(7, 2, 4, &attrs), 4)?;
        assert_eq!(sets, [properties("v6set", Some(IpSetFamily::Ipv6), false)]);
        Ok(())
    }

    #[test]
    fn list_response_preserves_missing_family_for_manager_header_fallback() -> Result<(), Error> {
        let mut attrs = Vec::new();
        attrs.extend(attr(2, b"fallback\0", false, false));
        attrs.extend(attr(3, b"hash:ip\0", false, false));
        let sets = decode_list_response(&response(7, 2, 9, &attrs), 9)?;
        assert_eq!(sets, [properties("fallback", None, true)]);

        let mut attrs = Vec::new();
        attrs.extend(attr(3, b"hash:net\0", false, false));
        attrs.extend(attr(5, &[10], false, false));
        let header = decode_header_response(&response(12, 2, 10, &attrs), 10, "fallback")?;
        let mut expected = properties("fallback", Some(IpSetFamily::Ipv6), false);
        expected.type_name = "hash:net".to_owned();
        assert_eq!(header, Some(expected));
        Ok(())
    }

    #[derive(Clone)]
    struct FakeConnection {
        family: IpSetFamily,
        sets: Vec<IpSetProperties>,
        header: Option<IpSetProperties>,
        calls: Arc<Mutex<Vec<String>>>,
        close_error: Option<Error>,
    }

    impl IpSetConnection for FakeConnection {
        fn list_all(&self) -> Result<Vec<IpSetProperties>, Error> {
            self.calls
                .lock()
                .map_err(|_| Error::msg("poisoned calls"))?
                .push(format!("{:?}:list", self.family));
            Ok(self.sets.clone())
        }

        fn header(&self, name: &str) -> Result<Option<IpSetProperties>, Error> {
            self.calls
                .lock()
                .map_err(|_| Error::msg("poisoned calls"))?
                .push(format!("{:?}:header:{name}", self.family));
            Ok(self.header.clone())
        }

        fn add(&self, name: &str, ips: &[IpAddr]) -> Result<(), Error> {
            self.calls
                .lock()
                .map_err(|_| Error::msg("poisoned calls"))?
                .push(format!("{:?}:add:{name}:{}", self.family, ips.len()));
            Ok(())
        }

        fn close(&self) -> Result<(), Error> {
            self.calls
                .lock()
                .map_err(|_| Error::msg("poisoned calls"))?
                .push(format!("{:?}:close", self.family));
            self.close_error.clone().map_or(Ok(()), Err)
        }
    }

    #[test]
    fn backend_lists_and_headers_on_ipv4_and_routes_adds_by_set_family() -> Result<(), Error> {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let backend = LinuxIpSetBackend::from_connections(
            Box::new(FakeConnection {
                family: IpSetFamily::Ipv4,
                sets: vec![properties("v4set", Some(IpSetFamily::Ipv4), false)],
                header: Some(properties("fallback", Some(IpSetFamily::Ipv6), false)),
                calls: Arc::clone(&calls),
                close_error: None,
            }),
            Box::new(FakeConnection {
                family: IpSetFamily::Ipv6,
                sets: Vec::new(),
                header: None,
                calls: Arc::clone(&calls),
                close_error: None,
            }),
        );

        assert_eq!(backend.list_all()?.len(), 1);
        assert!(backend.header("fallback")?.is_some());
        backend.add(
            &properties("v4set", Some(IpSetFamily::Ipv4), false),
            &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
        )?;
        backend.add(
            &properties("v6set", Some(IpSetFamily::Ipv6), false),
            &[IpAddr::V6(Ipv6Addr::LOCALHOST)],
        )?;
        assert_eq!(
            *calls.lock().map_err(|_| Error::msg("poisoned calls"))?,
            [
                "Ipv4:list",
                "Ipv4:header:fallback",
                "Ipv4:add:v4set:1",
                "Ipv6:add:v6set:1",
            ]
        );
        Ok(())
    }

    #[test]
    fn backend_closes_both_families_and_joins_errors() -> Result<(), Error> {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let backend = LinuxIpSetBackend::from_connections(
            Box::new(FakeConnection {
                family: IpSetFamily::Ipv4,
                sets: Vec::new(),
                header: None,
                calls: Arc::clone(&calls),
                close_error: Some(Error::msg("v4 close failed")),
            }),
            Box::new(FakeConnection {
                family: IpSetFamily::Ipv6,
                sets: Vec::new(),
                header: None,
                calls: Arc::clone(&calls),
                close_error: Some(Error::msg("v6 close failed")),
            }),
        );

        let err = backend
            .close()
            .err()
            .ok_or_else(|| Error::msg("close unexpectedly passed"))?;
        assert_eq!(
            err.to_string(),
            "closing ipsets: v4 close failed\nv6 close failed"
        );
        assert_eq!(
            *calls.lock().map_err(|_| Error::msg("poisoned calls"))?,
            ["Ipv4:close", "Ipv6:close"]
        );
        Ok(())
    }
}
