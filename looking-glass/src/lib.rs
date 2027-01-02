// Shared core for lg-server (device access, NetBox/state, policy) plus the
// parsing/formatting that the lg-cli and lg-http frontends reuse.

pub mod command;
pub mod grammar;
pub mod config;
pub mod identity;
pub(crate) mod jsonfile;
pub mod netbox;
pub mod oidc;
pub mod participants;
pub mod peeringdb;
pub mod policy;
pub mod ratelimit;
pub mod structured;
pub mod format;
pub mod ixf;
pub mod participants_table;
pub mod mac_table;
pub mod discovered;
pub mod anomaly;
pub mod metrics;
pub mod alice;
pub mod health;
pub mod routing;
pub mod routing_format;
pub mod service;
pub mod startup;
pub mod visibility;

pub mod backend;
