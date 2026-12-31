use bytes::{Bytes, BytesMut};
use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use ts_disco_protocol::{MessageType, Ping, Pong};
use ts_keys::{DiscoKeyPair, DiscoPublicKey};
use ts_transport::DynEndpoint;
use ts_util::fmt::IterFmt;
use zerocopy::{Immutable, IntoBytes, KnownLayout, TryFromBytes};

use crate::{dataplane::IncomingDiscoMsg, env::Env};

pub struct Disco {
    env: Env,
}

impl kameo::Actor for Disco {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Env, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        env.subscribe::<IncomingDiscoMsg>(&slf).await?;
        env.register(None, &slf).await?;

        Ok(Self { env })
    }
}

#[derive(Clone)]
pub struct SendDisco {
    pub buf: Bytes,
    pub ep: DynEndpoint,
}

impl Message<IncomingDiscoMsg> for Disco {
    type Reply = ();

    #[tracing::instrument(skip_all, fields(ty = ?msg.packet.get().ty(), sender = ?msg.sender))]
    async fn handle(&mut self, msg: IncomingDiscoMsg, _ctx: &mut Context<Self, Self::Reply>) {
        let pkt = msg.packet.get();

        match pkt.ty() {
            Some(MessageType::CallMeMaybe) => {
                if !msg.sender.is_disco_coordinator() {
                    tracing::warn!("call me maybe received but from non-derp endpoint");
                    return;
                };

                let Some(cmm) = pkt.as_msg::<ts_disco_protocol::CallMeMaybe>() else {
                    tracing::error!("invalid discovery payload");
                    return;
                };

                for ep in &cmm.endpoints {
                    let addr = ep.socket_addr();
                    let ep = DynEndpoint::udp(ep.socket_addr());

                    let tx_id = rand::random();

                    let buf = match Self::mk_pkt::<Ping>(
                        Ping::size_with_padding(0),
                        &self.env.keys.disco_keys,
                        pkt.sender_pubkey(),
                        |ping| {
                            ping.node_key = self.env.keys.node_keys.public;
                            ping.tx_id = tx_id;
                        },
                    ) {
                        Ok(buf) => buf,
                        Err(e) => {
                            tracing::error!(error = %e, "building discovery response");
                            continue;
                        }
                    };

                    tracing::debug!(
                        %addr,
                        ?ep,
                        tx_id = ?format_args!("{:x?}", IterFmt::contiguous(&tx_id)),
                        "sent callmemaybe response ping"
                    );

                    if let Err(e) = self
                        .env
                        .publish_noretain(SendDisco {
                            buf: buf.clone(),
                            ep,
                        })
                        .await
                    {
                        tracing::error!(error = %e, "publishing disco response");
                    }
                }
            }
            Some(MessageType::Ping) => {
                let Some(ping) = pkt.as_msg::<Ping>() else {
                    tracing::error!("invalid discovery payload");
                    return;
                };
                tracing::debug!(?ping, "got ping");

                let Some(sender) = msg.sender.as_udp() else {
                    tracing::warn!(?ping, "ping is from non-udp peer, bail");
                    return;
                };

                let buf = match Self::mk_pkt::<Pong>(
                    Pong::size(),
                    &self.env.keys.disco_keys,
                    pkt.sender_pubkey(),
                    |pong| {
                        pong.tx_id = ping.tx_id;
                        pong.src = sender.into();
                    },
                ) {
                    Ok(buf) => buf,
                    Err(e) => {
                        tracing::error!(error = %e, "building discovery response");
                        return;
                    }
                };

                if let Err(e) = self
                    .env
                    .publish_noretain(SendDisco {
                        buf,
                        ep: msg.sender,
                    })
                    .await
                {
                    tracing::error!(error = %e, "publishing disco pong");
                }
            }
            Some(MessageType::Pong) => {
                // ignore, handled by path discovery
            }
            Some(_ty) => {
                tracing::trace!("unhandled disco type");
            }
            None => {
                tracing::warn!("unknown disco type");
            }
        }
    }
}

impl Disco {
    pub fn mk_pkt<Msg>(
        payload_size: usize,
        disco_keys: &DiscoKeyPair,
        rcpt_key: &DiscoPublicKey,
        f: impl FnOnce(&mut Msg),
    ) -> Result<Bytes, ts_disco_protocol::Error>
    where
        Msg: ?Sized
            + ts_disco_protocol::Message
            + Immutable
            + TryFromBytes
            + IntoBytes
            + KnownLayout,
    {
        let msg_size = ts_disco_protocol::Packet::size_for_message(payload_size);
        let mut buf = BytesMut::zeroed(msg_size);

        let resp = ts_disco_protocol::Packet::init_from_bytes::<Msg>(&mut buf, f)?;

        resp.encrypt_in_place(&disco_keys.private, rcpt_key, rand::random())?;

        Ok(buf.freeze())
    }
}
