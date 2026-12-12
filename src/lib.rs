#[macro_use]
extern crate log;

mod conn_watch;
mod date;
mod http_server;
mod request;
mod response;
mod server_timing;
mod upgrade;

#[cfg(feature = "client")]
pub mod client;

pub use conn_watch::{connection_overflows, set_connection_overflow_hook, ConnectionOverflow};
pub use http_server::{HttpServer, HttpServerWithHeaders, HttpService, HttpServiceFactory};
pub use request::{
    decode_default, decode_large, decode_standard, decode_xlarge, rejected_request, BodyReader,
    MaxHeaders, RejectedRequest, Request, MAX_REQUEST_HEAD_BYTES,
};
pub use response::{ChunkedBodyWriter, IntoResponseHeader, Response, ResponseHeader};
pub use upgrade::Upgraded;
