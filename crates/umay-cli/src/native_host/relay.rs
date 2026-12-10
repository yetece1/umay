//! The agent requests the browser host relays: exactly `PairRequest`,
//! `PairPoll`, `ExtChallenge` and `Ext`. [`Relayed`] is the
//! only place in the host that builds an agent [`Request`]; the parent
//! module does not import `Request` at all (pinned by a test there), so a
//! browser message cannot reach any other agent request, such as a pairing
//! confirmation or an unlock.

use umay_agent::client::{ClientError, Session};
use umay_agent::proto::{ExtOp, Request, Response};
use umay_app::native::msg::HostRequest;

/// Which of the four relayed requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    PairRequest,
    PairPoll,
    ExtChallenge,
    Ext,
}

/// An agent request the host may send.
pub(super) enum Relayed {
    PairRequest { public_key: Vec<u8>, label: String },
    PairPoll { public_key: Vec<u8> },
    ExtChallenge,
    Ext { key_id: [u8; 16], origin: String, signature: Vec<u8>, op: ExtOp },
}

impl Relayed {
    pub(super) fn kind(&self) -> Kind {
        match self {
            Self::PairRequest { .. } => Kind::PairRequest,
            Self::PairPoll { .. } => Kind::PairPoll,
            Self::ExtChallenge => Kind::ExtChallenge,
            Self::Ext { .. } => Kind::Ext,
        }
    }

    fn into_request(self) -> Request {
        match self {
            Self::PairRequest { public_key, label } => Request::PairRequest { public_key, label },
            Self::PairPoll { public_key } => Request::PairPoll { public_key },
            Self::ExtChallenge => Request::ExtChallenge,
            Self::Ext { key_id, origin, signature, op } => Request::Ext { key_id, origin, signature, op },
        }
    }

    /// Sends this request on `session`.
    pub(super) fn send(self, session: &mut Session) -> Result<Response, ClientError> {
        session.call(&self.into_request())
    }
}

/// The relayed request a browser message leads to. No wildcard arm: a new
/// [`HostRequest`] variant does not compile until it is mapped to one of
/// the four.
pub(super) fn kind_of(req: &HostRequest) -> Kind {
    match req {
        HostRequest::PairRequest { .. } => Kind::PairRequest,
        HostRequest::PairPoll { .. } => Kind::PairPoll,
        HostRequest::Challenge => Kind::ExtChallenge,
        HostRequest::Matches { .. } | HostRequest::Fill { .. } | HostRequest::Copy { .. } => Kind::Ext,
    }
}

#[cfg(test)]
mod tests {
    use umay_app::native::msg::CopyFieldName;

    use super::*;

    /// One message of every [`HostRequest`] variant. The match has no
    /// wildcard, so a new variant breaks this test until it is listed.
    fn every_host_request() -> Vec<HostRequest> {
        let s = String::new;
        let all = vec![
            HostRequest::PairRequest { public_key: s(), label: s() },
            HostRequest::PairPoll { public_key: s() },
            HostRequest::Challenge,
            HostRequest::Matches { key_id: s(), signature: s(), url: s() },
            HostRequest::Fill { key_id: s(), signature: s(), vault_id: s(), item_id: s(), url: s(), allow_http: false },
            HostRequest::Copy {
                key_id: s(),
                signature: s(),
                vault_id: s(),
                item_id: s(),
                url: s(),
                allow_http: false,
                field: CopyFieldName::Password,
            },
        ];
        for r in &all {
            match r {
                HostRequest::PairRequest { .. }
                | HostRequest::PairPoll { .. }
                | HostRequest::Challenge
                | HostRequest::Matches { .. }
                | HostRequest::Fill { .. }
                | HostRequest::Copy { .. } => {}
            }
        }
        all
    }

    #[test]
    fn every_host_request_relays_one_of_the_four() {
        let kinds: Vec<Kind> = every_host_request().iter().map(kind_of).collect();
        assert_eq!(kinds, [Kind::PairRequest, Kind::PairPoll, Kind::ExtChallenge, Kind::Ext, Kind::Ext, Kind::Ext]);
    }

    #[test]
    fn relayed_builds_only_the_four_agent_requests() {
        let op = ExtOp::Matches { url: "https://a.b".into() };
        let all = [
            Relayed::PairRequest { public_key: vec![1], label: "l".into() },
            Relayed::PairPoll { public_key: vec![1] },
            Relayed::ExtChallenge,
            Relayed::Ext { key_id: [0; 16], origin: "o".into(), signature: vec![2], op },
        ];
        for r in all {
            let kind = r.kind();
            let req = r.into_request();
            let built = match req {
                Request::PairRequest { .. } => Kind::PairRequest,
                Request::PairPoll { .. } => Kind::PairPoll,
                Request::ExtChallenge => Kind::ExtChallenge,
                Request::Ext { .. } => Kind::Ext,
                _ => panic!("the host built another agent request"),
            };
            assert_eq!(built, kind);
        }
    }
}
