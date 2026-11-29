//! Microserviço HTTP que expõe a assinatura VIDaaS, SafeWeb e Bird ID.
//!
//! A lógica vive na lib (testável por testes de integração); `main.rs` é só a
//! casca que lê o ambiente e sobe o servidor.

pub mod app;
pub mod birdid_handlers;
pub mod birdid_pending;
pub mod error;
pub mod handlers;
pub mod pending;
pub mod safeweb_handlers;
