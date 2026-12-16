use axum::{
    body::{Body, Bytes, to_bytes},
    http::{Method, Request, Response, header, request},
};
use helm_core::{NetworkProfile, NetworkProfileParams};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use serde::{Serialize, de::DeserializeOwned};
use std::{error::Error, time::Duration};
use tokio::runtime::{Builder, Runtime};

pub fn node_profile() -> NetworkProfile {
    NetworkProfile::new(NetworkProfileParams {
        initial_supply: u64::MAX,
        max_difficulty: 256,
        reward_cap: 10_000_000,
        ..*NetworkProfile::pilot().parameters()
    })
    .expect("valid node profile")
}

pub type HttpResult<T> = Result<T, Box<dyn Error>>;

pub struct HttpClient {
    runtime: Runtime,
    client: Client<HttpConnector, Body>,
    base_url: String,
    timeout: Duration,
}

impl HttpClient {
    pub fn new(port: u16, timeout: Duration) -> Self {
        Self {
            runtime: Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("build test HTTP runtime"),
            client: Client::builder(TokioExecutor::new()).build_http(),
            base_url: format!("http://127.0.0.1:{port}"),
            timeout,
        }
    }

    pub fn get(&self, path: &str) -> HttpResult<Response<Bytes>> {
        self.request(path, Request::builder(), Body::empty())
    }

    pub fn post_json<B: Serialize>(&self, path: &str, body: &B) -> HttpResult<Response<Bytes>> {
        let request = Request::builder()
            .method(Method::POST)
            .header(header::CONTENT_TYPE, "application/json");
        self.request(path, request, Body::from(serde_json::to_vec(body)?))
    }

    pub fn request(
        &self,
        path: &str,
        request: request::Builder,
        body: Body,
    ) -> HttpResult<Response<Bytes>> {
        let request = request.uri(format!("{}{path}", self.base_url)).body(body)?;
        self.runtime.block_on(async {
            tokio::time::timeout(self.timeout, async {
                let (parts, body) = self.client.request(request).await?.into_parts();
                let body = to_bytes(Body::new(body), usize::MAX).await?;
                Ok(Response::from_parts(parts, body))
            })
            .await?
        })
    }
}

pub trait JsonResponse {
    fn json<T: DeserializeOwned>(&self) -> serde_json::Result<T>;
}

impl JsonResponse for Response<Bytes> {
    fn json<T: DeserializeOwned>(&self) -> serde_json::Result<T> {
        serde_json::from_slice(self.body())
    }
}
