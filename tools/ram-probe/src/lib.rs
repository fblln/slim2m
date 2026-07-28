#![no_std]

use core::mem::size_of;
use slim2m_core::blockwise::Block1Receiver;
use slim2m_core::objects::Device;
use slim2m_core::Object;
use slim2m_core::{Client, Endpoint, SingleServer};

/// One server and one simultaneous observation: the worked minimal deployment.
pub type MinimalClient = Client<'static, 'static, 1, 1>;
/// Endpoint metadata for the worked minimal deployment.
pub type MinimalEndpoint = Endpoint<'static, 'static, 1, 1, SingleServer, 2>;

/// Target-dependent bytes occupied by the Client state.
pub const CLIENT_BYTES: usize = size_of::<MinimalClient>();
/// Target-dependent bytes occupied by all Endpoint state, including Client.
pub const ENDPOINT_BYTES: usize = size_of::<MinimalEndpoint>();
/// Target-dependent bytes occupied by one caller-owned Block1 receiver.
pub const BLOCK1_RECEIVER_BYTES: usize = size_of::<Block1Receiver>();
/// Target-dependent bytes occupied by the standard Device object.
pub const DEVICE_BYTES: usize = size_of::<Device>();
/// Backing storage for one entry in the borrowed Object registry.
pub const OBJECT_REGISTRY_ENTRY_BYTES: usize = size_of::<&'static mut dyn Object>();

// Force target layout and leave easy-to-inspect symbols in the object file. These are
// measurement tooling, not buffers used by an application.
#[used]
pub static CLIENT_LAYOUT: [u8; CLIENT_BYTES] = [0; CLIENT_BYTES];
#[used]
pub static ENDPOINT_LAYOUT: [u8; ENDPOINT_BYTES] = [0; ENDPOINT_BYTES];
#[used]
pub static BLOCK1_RECEIVER_LAYOUT: [u8; BLOCK1_RECEIVER_BYTES] = [0; BLOCK1_RECEIVER_BYTES];
#[used]
pub static DEVICE_LAYOUT: [u8; DEVICE_BYTES] = [0; DEVICE_BYTES];
#[used]
pub static OBJECT_REGISTRY_ENTRY_LAYOUT: [u8; OBJECT_REGISTRY_ENTRY_BYTES] =
    [0; OBJECT_REGISTRY_ENTRY_BYTES];
