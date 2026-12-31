//! One-time Stripe Connect Checkout. An operator approves the quote and an owner
//! completes checkout in Stripe. The workload never receives a payment capability.
use crate::{App, error_response, no_store, operations, policy::validate_target, unix_seconds};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use reqwest::Url;
use rusqlite::{Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;

const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
const BAD: StatusCode = StatusCode::BAD_GATEWAY;
const INVALID: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Wallet {
    pub(crate) merchant: String,
    item: String,
    pub(crate) currency: String,
    unit_amount: u64,
    max_quantity: u64,
    pub(crate) daily_limit: u64,
    success_url: String,
    cancel_url: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    quantity: u64,
}

#[derive(Serialize)]
pub(crate) struct Quote<'a> {
    checkout: &'a Wallet,
    quantity: u64,
    pub(crate) total_minor: u64,
    operation_id: String,
    mode: &'static str,
}

impl Wallet {
    pub(crate) fn validate(&self, url: &Url) -> Result<(), &'static str> {
        if url.as_str() != "https://api.stripe.com/v1/checkout/sessions"
            || !self.merchant.strip_prefix("acct_").is_some_and(|id| {
                (6..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
            })
            || self.item.trim().is_empty()
            || self.item.len() > 120
            || self.item.chars().any(char::is_control)
            || !matches!(
                self.currency.as_str(),
                "usd" | "eur" | "gbp" | "aud" | "cad"
            )
            || !(1..=100).contains(&self.max_quantity)
            || !(1..=99_999_999).contains(&self.daily_limit)
            || self.unit_amount == 0
            || self.unit_amount > self.daily_limit / self.max_quantity
            || [&self.success_url, &self.cancel_url]
                .iter()
                .any(|s| s.len() > 512 || validate_target(s).is_err())
        {
            return Err(
                "invalid one-time Stripe Checkout destination, merchant, item, currency, return URL or budget",
            );
        }
        Ok(())
    }

    pub(crate) fn prepare(&self, body: &[u8], id: Option<&str>) -> Result<Quote<'_>, StatusCode> {
        let Input { quantity } = serde_json::from_slice(body).map_err(|_| INVALID)?;
        if !(1..=self.max_quantity).contains(&quantity) {
            return Err(INVALID);
        }
        Ok(Quote {
            checkout: self,
            quantity,
            total_minor: self.unit_amount * quantity,
            operation_id: id.ok_or(StatusCode::PRECONDITION_REQUIRED)?.to_owned(),
            mode: "one-time Stripe Checkout, human payment required",
        })
    }

    // Reserve before dispatch, in the same transaction as the operation receipt.
    // A timed-out request could still have created a payable checkout.
    pub(crate) fn reserve(&self, tx: &Transaction<'_>, amount: u64) -> Result<(), StatusCode> {
        if amount == 0 || amount > self.daily_limit {
            return Err(StatusCode::FORBIDDEN);
        }
        // The colon keeps monetary usage disjoint from user-defined governance
        // accounts. The existing recovery workflow preserves both types of usage.
        let account = format!("stripe:{}:{}", self.merchant, self.currency);
        let day = crate::governance::usage_day(tx)?;
        let changed = tx
            .execute(
                "INSERT INTO operation_usage(day,account,operation,used)
                 VALUES (?1,?2,'checkout',?3)
                 ON CONFLICT(day,account,operation) DO UPDATE SET used=used+excluded.used
                 WHERE used+excluded.used<=?4",
                params![day, account, amount, self.daily_limit],
            )
            .map_err(|_| UNAVAILABLE)?;
        if changed != 1 {
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
        Ok(())
    }
}

impl Quote<'_> {
    pub(crate) async fn execute(
        &self,
        request: reqwest::RequestBuilder,
        reference: &str,
    ) -> Result<Link, StatusCode> {
        let w = self.checkout;
        let expires = unix_seconds()? + 2100;
        let fields = [
            ("mode", "payment"),
            ("payment_method_types[0]", "card"),
            ("adaptive_pricing[enabled]", "false"),
            ("line_items[0][price_data][currency]", w.currency.as_str()),
            ("line_items[0][price_data][product_data][name]", &w.item),
            (
                "line_items[0][price_data][unit_amount]",
                &w.unit_amount.to_string(),
            ),
            ("line_items[0][quantity]", &self.quantity.to_string()),
            ("client_reference_id", reference),
            ("expires_at", &expires.to_string()),
            ("success_url", &w.success_url),
            ("cancel_url", &w.cancel_url),
        ];
        let response = request
            .header("Stripe-Account", &w.merchant)
            .header("Idempotency-Key", reference)
            .form(&fields)
            .send()
            .await
            .map_err(crate::upstream_error)?;
        let data = crate::provider_http::success_json(response).await?;
        let id = data["id"]
            .as_str()
            .filter(|v| {
                v.strip_prefix("cs_test_")
                    .or_else(|| v.strip_prefix("cs_live_"))
                    .is_some_and(|suffix| {
                        (1..=240).contains(&suffix.len())
                            && suffix.bytes().all(|c| c.is_ascii_alphanumeric())
                    })
            })
            .ok_or(BAD)?;
        let url = data["url"]
            .as_str()
            .filter(|v| v.len() <= 8192)
            .ok_or(BAD)?;
        let parsed = Url::parse(url).map_err(|_| BAD)?;
        if data["mode"] != "payment"
            || data["status"] != "open"
            || data["payment_status"] != "unpaid"
            || data["client_reference_id"] != reference
            || data["currency"] != w.currency
            || data["amount_total"] != self.total_minor
            || data["expires_at"] != expires
            || parsed.origin().ascii_serialization() != "https://checkout.stripe.com"
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.path() != format!("/c/pay/{id}")
            || parsed.as_str() != url
        {
            return Err(BAD);
        }
        Ok(Link {
            url: url.to_owned(),
            expires,
            summary: json!({"merchant":w.merchant,"item":w.item,
             "quantity":self.quantity,"currency":w.currency,"total_minor":self.total_minor}),
        })
    }
}

pub(crate) struct Link {
    url: String,
    expires: i64,
    summary: Value,
}

#[derive(Default)]
pub(crate) struct Links(HashMap<(String, String), Link>);

impl Links {
    pub(crate) fn save(&mut self, agent: &str, id: &str, link: Link) -> Result<(), StatusCode> {
        let now = unix_seconds()?;
        self.0.retain(|_, v| v.expires > now);
        if self.0.len() >= 1024 {
            return Err(UNAVAILABLE);
        }
        self.0.insert((agent.to_owned(), id.to_owned()), link);
        Ok(())
    }
    pub(crate) fn available(&self, agent: &str, id: &str, now: i64) -> bool {
        self.0
            .get(&(agent.to_owned(), id.to_owned()))
            .is_some_and(|v| v.expires > now)
    }
}

pub(crate) async fn checkout(
    State(app): State<App>,
    Path((agent, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let read = || {
        app.authorize_provider_owner(&headers)?;
        let store = app.accounts.as_ref().ok_or(UNAVAILABLE)?;
        if operations::held(store)? {
            return Err(UNAVAILABLE);
        }
        app.require_workload_active(&agent)?;
        let route: String = store
            .connection()?
            .query_row(
                "SELECT route FROM operations WHERE agent=?1 AND id=?2 AND state='succeeded'",
                params![agent, id],
                |row| row.get(0),
            )
            .map_err(|error| match error {
                rusqlite::Error::QueryReturnedNoRows => StatusCode::NOT_FOUND,
                _ => UNAVAILABLE,
            })?;
        if app.mode(&agent, &route) == crate::policy::Mode::Deny {
            return Err(StatusCode::FORBIDDEN);
        }
        let links = app.checkouts.lock().map_err(|_| UNAVAILABLE)?;
        let now = unix_seconds()?;
        let link = links
            .0
            .get(&(agent, id))
            .filter(|link| link.expires > now)
            .ok_or(StatusCode::NOT_FOUND)?;
        Ok(no_store(
            Json(json!({"url":link.url,"expires":link.expires,"order":link.summary}))
                .into_response(),
        ))
    };
    read().unwrap_or_else(error_response)
}
