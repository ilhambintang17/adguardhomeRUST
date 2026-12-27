//! The system calls that have no safe wrapper.

#![expect(unsafe_code, reason = "packet sockets and the MTU ioctl")]

use std::io;
use std::os::fd::{AsRawFd as _, BorrowedFd};

/// Sends an Ethernet frame on the interface with `index`, on a packet socket.
pub(super) fn send_frame(
    socket: BorrowedFd<'_>,
    index: u32,
    mac: [u8; 6],
    frame: &[u8],
) -> io::Result<()> {
    // SAFETY: `sockaddr_ll` is plain integers, for which zero is valid.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as libc::c_ushort;
    address.sll_protocol = (libc::ETH_P_IP as u16).to_be();
    address.sll_ifindex = i32::try_from(index).map_err(io::Error::other)?;
    address.sll_halen = 6;
    address.sll_addr[..6].copy_from_slice(&mac);
    // SAFETY: the buffer and the address are valid for the given lengths, and
    // the descriptor is borrowed for the call.
    let sent = unsafe {
        libc::sendto(
            socket.as_raw_fd(),
            frame.as_ptr().cast(),
            frame.len(),
            0,
            (&raw const address).cast(),
            size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

/// Binds a packet socket to the IPv4 frames of the interface with `index`.
pub(super) fn bind_packet(socket: BorrowedFd<'_>, index: u32) -> io::Result<()> {
    // SAFETY: `sockaddr_ll` is plain integers, for which zero is valid.
    let mut address: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    address.sll_family = libc::AF_PACKET as libc::c_ushort;
    address.sll_protocol = (libc::ETH_P_IP as u16).to_be();
    address.sll_ifindex = i32::try_from(index).map_err(io::Error::other)?;
    // SAFETY: the address is valid for the given length, and the descriptor is
    // borrowed for the call.
    let status = unsafe {
        libc::bind(
            socket.as_raw_fd(),
            (&raw const address).cast(),
            size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

/// The MTU of an interface in the network namespace of `socket`.
pub(super) fn mtu(socket: BorrowedFd<'_>, name: &str) -> io::Result<u32> {
    // SAFETY: `ifreq` is a name and a union of plain data.
    let mut request: libc::ifreq = unsafe { std::mem::zeroed() };
    if name.len() >= request.ifr_name.len() {
        return Err(io::Error::other("interface name too long"));
    }
    for (slot, byte) in request.ifr_name.iter_mut().zip(name.bytes()) {
        *slot = byte as libc::c_char;
    }
    // SAFETY: the request is valid and lives through the call, which writes the
    // MTU member of the union.
    let status =
        unsafe { libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFMTU as _, &raw mut request) };
    if status < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call above set this member.
    let mtu = unsafe { request.ifr_ifru.ifru_mtu };

    u32::try_from(mtu).map_err(io::Error::other)
}
