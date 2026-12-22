//! sflow-demand: switch-to-switch backbone demand from the VXLAN outer headers
//! in sFlow samples (SFMIX design doc 021, "Demand collector").
pub mod decode;
pub mod state;
pub mod synth;

#[cfg(test)]
mod tests;
