use crate::config::Probe;
use anyhow::{Context, Result, ensure};
use proxy_protocol::ProbeObservation;
use rand::Rng;
use reqwest::{Client, Url, redirect::Policy};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::watch;
use uuid::Uuid;

pub type Observations = (Option<ProbeObservation>, Option<ProbeObservation>);

pub struct Endpoint {
    client: Client,
    url: Url,
    family4: bool,
}
impl Endpoint {
    fn new(url: &str, family4: bool, ca: Option<&reqwest::Certificate>) -> Result<Self> {
        let local = if family4 {
            IpAddr::V4(Ipv4Addr::UNSPECIFIED)
        } else {
            IpAddr::V6(Ipv6Addr::UNSPECIFIED)
        };
        let mut builder = Client::builder()
            .no_proxy()
            .https_only(true)
            .redirect(Policy::none())
            .timeout(Duration::from_secs(8))
            .local_address(local);
        if let Some(ca) = ca {
            builder = builder.add_root_certificate(ca.clone());
        }
        Ok(Self {
            client: builder.build()?,
            url: Url::parse(url)?,
            family4,
        })
    }
    async fn observe(&self, challenge: &str) -> Result<ProbeObservation> {
        let nonce = format!("{}{}", challenge, Uuid::new_v4().simple());
        let mut url = self.url.clone();
        url.query_pairs_mut().append_pair("nonce", &nonce);
        let mut response = self.client.get(url).send().await?;
        ensure!(response.status().is_success(), "probe request failed");
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            ensure!(
                body.len().saturating_add(chunk.len()) <= 4096,
                "oversize probe response"
            );
            body.extend_from_slice(&chunk);
        }
        let info: ProbeObservation = serde_json::from_slice(&body)?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        ensure!(
            now.abs_diff(info.unix_seconds) <= 60
                && info.ip.is_ipv4() == self.family4
                && !info.request_id.is_nil(),
            "invalid probe observation"
        );
        {
            ensure!(
                info.nonce.as_deref() == Some(nonce.as_str()),
                "probe nonce mismatch"
            );
        }
        Ok(info)
    }
}
pub struct Probes {
    v4: Option<Endpoint>,
    v6: Option<Endpoint>,
    interval: u64,
}
impl Probes {
    pub fn new(cfg: &Probe) -> Result<Self> {
        let ca = cfg
            .ca_file
            .as_ref()
            .map(|path| -> Result<_> {
                Ok(reqwest::Certificate::from_pem(
                    &std::fs::read(path).context("read probe CA")?,
                )?)
            })
            .transpose()?;
        let v4 = cfg
            .ipv4_url
            .as_deref()
            .map(|s| Endpoint::new(s, true, ca.as_ref()))
            .transpose()?;
        let v6 = cfg
            .ipv6_url
            .as_deref()
            .map(|s| Endpoint::new(s, false, ca.as_ref()))
            .transpose()?;
        Ok(Self {
            v4,
            v6,
            interval: cfg.interval_seconds,
        })
    }
    pub async fn run(&self, tx: watch::Sender<Observations>, challenge: &str) {
        if self.v4.is_none() && self.v6.is_none() {
            std::future::pending::<()>().await;
        }
        let mut delay = rand::thread_rng().gen_range(0..self.interval * 1000);
        loop {
            tokio::time::sleep(Duration::from_millis(delay)).await;
            let observe = async |ep: &Option<Endpoint>| {
                if let Some(ep) = ep {
                    ep.observe(challenge).await.ok()
                } else {
                    None
                }
            };
            let reports = tokio::join!(observe(&self.v4), observe(&self.v6));
            if tx.send(reports).is_err() {
                return;
            }
            delay = rand::thread_rng().gen_range(self.interval * 900..=self.interval * 1100);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use tokio::{
        io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;

    #[tokio::test]
    async fn trusted_https_binds_challenge_and_enforces_response_limits() {
        let temp = tempfile::tempdir().unwrap();
        let signed = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let cert = temp.path().join("test.pem");
        let key = temp.path().join("test-key.pem");
        fs::write(&cert, signed.cert.pem()).unwrap();
        fs::write(&key, signed.signing_key.serialize_pem()).unwrap();
        let ca = reqwest::Certificate::from_pem(signed.cert.pem().as_bytes()).unwrap();
        let acceptor = TlsAcceptor::from(std::sync::Arc::new(
            proxy_protocol::server_tls(&cert, &key).unwrap(),
        ));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let challenge = "ba".repeat(16);
        let expected = challenge.clone();
        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let (socket, peer) = listener.accept().await.unwrap();
                let Ok(stream) = acceptor.accept(socket).await else {
                    continue;
                };
                let mut buf = BufReader::new(stream);
                let mut line = String::new();
                buf.read_line(&mut line).await.unwrap();
                let path = line.split_whitespace().nth(1).unwrap();
                let url = Url::parse(&format!("https://{addr}{path}")).unwrap();
                let nonce = url
                    .query_pairs()
                    .find(|(key, _)| key == "nonce")
                    .unwrap()
                    .1
                    .into_owned();
                assert!(nonce.starts_with(&expected));
                assert_eq!(nonce.len(), 64);
                let body = match url.path() {
                    "/oversize"=>"x".repeat(4097),
                    path=>json!({"ip":peer.ip(),"request_id":Uuid::new_v4(),"unix_seconds":SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
                        "nonce":if path=="/replay" {"invalid"}else{&nonce},"signature":null}).to_string(),
                };
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                buf.get_mut().write_all(response.as_bytes()).await.unwrap();
                buf.get_mut().shutdown().await.unwrap();
            }
        });
        let make = |path: &str, ca: Option<&reqwest::Certificate>| {
            Endpoint::new(&format!("https://{addr}/{path}"), true, ca).unwrap()
        };
        assert!(
            make("observation", Some(&ca))
                .observe(&challenge)
                .await
                .is_ok()
        );
        assert!(make("replay", Some(&ca)).observe(&challenge).await.is_err());
        assert!(
            make("oversize", Some(&ca))
                .observe(&challenge)
                .await
                .is_err()
        );
        assert!(make("untrusted", None).observe(&challenge).await.is_err());
        server.await.unwrap();
    }
}
