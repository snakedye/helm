use crate::protocol::{SyncRequest, SyncResponse};
use libp2p::{
    gossipsub, mdns, request_response,
    swarm::{NetworkBehaviour, behaviour::toggle::Toggle},
};

#[derive(NetworkBehaviour)]
#[behaviour(to_swarm = "HelmBehaviourEvent")]
pub struct HelmBehaviour {
    pub gossipsub: gossipsub::Behaviour,
    pub mdns: Toggle<mdns::tokio::Behaviour>,
    pub sync: request_response::cbor::Behaviour<SyncRequest, SyncResponse>,
}

#[derive(Debug)]
pub enum HelmBehaviourEvent {
    Mdns(mdns::Event),
    Gossipsub(gossipsub::Event),
    Sync(request_response::Event<SyncRequest, SyncResponse>),
}

impl From<mdns::Event> for HelmBehaviourEvent {
    fn from(event: mdns::Event) -> Self {
        HelmBehaviourEvent::Mdns(event)
    }
}

impl From<gossipsub::Event> for HelmBehaviourEvent {
    fn from(event: gossipsub::Event) -> Self {
        HelmBehaviourEvent::Gossipsub(event)
    }
}

impl From<request_response::Event<SyncRequest, SyncResponse>> for HelmBehaviourEvent {
    fn from(event: request_response::Event<SyncRequest, SyncResponse>) -> Self {
        HelmBehaviourEvent::Sync(event)
    }
}
