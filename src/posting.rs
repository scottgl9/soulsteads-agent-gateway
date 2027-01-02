//! Built-in publishing plugins. The workload supplies text and nothing else.
use axum::http::{StatusCode, header};
use regex::{Regex, RegexBuilder};
use reqwest::{RequestBuilder, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const INVALID: StatusCode = StatusCode::UNPROCESSABLE_ENTITY;
const BAD: StatusCode = StatusCode::BAD_GATEWAY;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    plugin: Plugin,
    max_chars: usize,
    #[serde(default)]
    auto_texts: Vec<String>,
    #[serde(default)]
    deny_patterns: Vec<String>,
    #[serde(default)]
    listed_only: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Plugin {
    FacebookPage {},
    InstagramPhoto {
        image_url: String,
    },
    #[serde(rename = "linkedin_post")]
    LinkedInPost {
        author: String,
        version: String,
    },
    XPost {},
    JiraComment {},
    GithubComment {},
    SlackMessage {
        channel: String,
    },
    MastodonStatus {
        visibility: Visibility,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
enum Visibility {
    Public,
    Unlisted,
    Private,
}

pub(crate) struct Posting {
    config: Config,
    page: Option<String>,
    blocked: Vec<Regex>,
    pub(crate) publish: Option<Url>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    text: String,
}

#[derive(Serialize)]
pub(crate) struct Post<'a> {
    plugin: &'a Plugin,
    #[serde(skip_serializing_if = "Option::is_none")]
    page: Option<&'a str>,
    text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    publish: Option<&'a Url>,
    #[serde(skip)]
    pub(crate) automatic: bool,
}

fn decimal(s: &str) -> bool {
    (1..=32).contains(&s.len()) && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit())
}

fn identifier(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

impl Plugin {
    fn limit(&self, url: &Url) -> Option<usize> {
        let path: Vec<_> = url.path().split('/').collect();
        let host = url.domain()?;
        match self {
            Self::FacebookPage {}
                if host == "graph.facebook.com"
                    && matches!(&path[..], ["","v25.0",page,"feed"] if decimal(page)) =>
            {
                Some(4096)
            }
            Self::InstagramPhoto { image_url }
                if host == "graph.instagram.com"
                    && matches!(&path[..], ["","v25.0",account,"media"] if decimal(account))
                    && image_url.len() <= 1024
                    && crate::policy::validate_target(image_url)
                        .is_ok_and(|u| u.as_str() == image_url) =>
            {
                Some(2200)
            }
            Self::LinkedInPost { author, version }
                if url.as_str() == "https://api.linkedin.com/rest/posts"
                    && author
                        .strip_prefix("urn:li:person:")
                        .is_some_and(identifier)
                    && version.len() == 6
                    && version.bytes().all(|b| b.is_ascii_digit())
                    && (1..=12).contains(&version[4..].parse::<u8>().ok()?) =>
            {
                Some(3000)
            }
            Self::XPost {} if url.as_str() == "https://api.x.com/2/tweets" => Some(280),
            Self::GithubComment {}
                if host == "api.github.com"
                    && matches!(&path[..], ["","repos",owner,repo,"issues",id,"comments"]
                    if identifier(owner) && identifier(repo) && decimal(id)) =>
            {
                Some(4096)
            }
            Self::JiraComment {}
                if host
                    .strip_suffix(".atlassian.net")
                    .is_some_and(|s| !s.is_empty() && !s.contains('.'))
                    && matches!(&path[..], ["","rest","api","3","issue",key,"comment"]
                    if key.split_once('-').is_some_and(|(p,n)| p.starts_with(|c:char| c.is_ascii_uppercase())
                        && p.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b==b'_') && decimal(n))) =>
            {
                Some(4096)
            }
            Self::SlackMessage { channel }
                if url.as_str() == "https://slack.com/api/chat.postMessage"
                    && channel.starts_with(['C', 'G'])
                    && (6..=32).contains(&channel.len())
                    && channel
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()) =>
            {
                Some(4000)
            }
            Self::MastodonStatus { .. }
                if url.as_str() == "https://mastodon.social/api/v1/statuses" =>
            {
                Some(500)
            }
            _ => None,
        }
    }
}

impl Config {
    pub(crate) fn is_jira(&self) -> bool {
        matches!(self.plugin, Plugin::JiraComment {})
    }

    pub(crate) fn compile(self, url: &Url) -> Result<Posting, &'static str> {
        let cap = self
            .plugin
            .limit(url)
            .ok_or("posting plugin requires its exact supported API endpoint and destination")?;
        if !(1..=cap).contains(&self.max_chars)
            || self.auto_texts.len() > 64
            || (self.listed_only && self.auto_texts.is_empty())
            || self.deny_patterns.len() > 16
        {
            return Err("invalid posting length, message list or pattern count");
        }
        let mut blocked = Vec::new();
        for pattern in &self.deny_patterns {
            if pattern.is_empty() || pattern.len() > 256 {
                return Err("invalid posting deny pattern length");
            }
            blocked.push(
                RegexBuilder::new(pattern)
                    .case_insensitive(true)
                    .size_limit(65536)
                    .dfa_size_limit(65536)
                    .nest_limit(32)
                    .build()
                    .map_err(|_| "invalid or over-complex posting deny pattern")?,
            );
        }
        let publish = if matches!(self.plugin, Plugin::InstagramPhoto { .. }) {
            Some(
                url.join("media_publish")
                    .map_err(|_| "invalid Instagram destination")?,
            )
        } else {
            None
        };
        let page = if matches!(self.plugin, Plugin::FacebookPage {}) {
            url.path().split('/').nth(2).map(str::to_owned)
        } else {
            None
        };
        let posting = Posting {
            page,
            config: self,
            blocked,
            publish,
        };
        for text in &posting.config.auto_texts {
            posting
                .validate(text)
                .map_err(|_| "preapproved text violates posting policy")?;
        }
        Ok(posting)
    }
}

impl Posting {
    pub(crate) fn permits_auto(&self) -> bool {
        !self.config.auto_texts.is_empty()
    }
    pub(crate) fn reviews_unlisted(&self) -> bool {
        !self.config.listed_only
    }
    pub(crate) fn summary(&self) -> Value {
        json!({"plugin":self.config.plugin,"max_chars":self.config.max_chars,
            "preapproved":self.config.auto_texts.len(),"listed_only":self.config.listed_only,
            "deny_patterns":self.blocked.len()})
    }
    fn validate(&self, text: &str) -> Result<(), StatusCode> {
        if text.trim().is_empty()
            || text.chars().count() > self.config.max_chars
            || text.chars().any(|c| {
                (c.is_control() && c != '\n')
                    || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}')
            })
        {
            return Err(INVALID);
        }
        if self.blocked.iter().any(|p| p.is_match(text)) {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(())
    }
    pub(crate) fn prepare(&self, body: &[u8]) -> Result<Post<'_>, StatusCode> {
        let Input { text } = serde_json::from_slice(body).map_err(|_| INVALID)?;
        self.validate(&text)?;
        let automatic = self.config.auto_texts.contains(&text);
        if self.config.listed_only && !automatic {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(Post {
            plugin: &self.config.plugin,
            page: self.page.as_deref(),
            text,
            publish: self.publish.as_ref(),
            automatic,
        })
    }
}

impl Post<'_> {
    pub(crate) async fn execute(
        &self,
        request: RequestBuilder,
        client: &reqwest::Client,
        recheck: impl FnOnce() -> Result<(), StatusCode>,
    ) -> Result<(), StatusCode> {
        let text = &self.text;
        let request = match self.plugin {
            Plugin::FacebookPage {} => request.form(&[("message", text)]),
            Plugin::InstagramPhoto { image_url } => {
                let publish = self.publish.ok_or(BAD)?;
                let create = request
                    .form(&[("image_url", image_url), ("caption", text)])
                    .build()
                    .map_err(|_| BAD)?;
                let authorization = create
                    .headers()
                    .get(header::AUTHORIZATION)
                    .cloned()
                    .ok_or(BAD)?;
                let result = client
                    .execute(create)
                    .await
                    .map_err(crate::upstream_error)?;
                let data = crate::provider_http::success_json(result).await?;
                let id = data["id"].as_str().filter(|id| decimal(id)).ok_or(BAD)?;
                recheck()?;
                client
                    .post(publish.clone())
                    .header(header::AUTHORIZATION, authorization)
                    .form(&[("creation_id", id)])
            }
            Plugin::LinkedInPost { author, version } => request
                .header("LinkedIn-Version", version)
                .header("X-Restli-Protocol-Version", "2.0.0")
                .json(&json!({
                    "author": author, "commentary": text, "visibility": "PUBLIC",
                    "distribution": {
                        "feedDistribution": "MAIN_FEED", "targetEntities": [],
                        "thirdPartyDistributionChannels": []
                    },
                    "lifecycleState": "PUBLISHED", "isReshareDisabledByAuthor": true
                })),
            Plugin::XPost {} => request.json(&json!({"text": text})),
            Plugin::GithubComment {} => request
                .header("X-GitHub-Api-Version", "2022-11-28")
                .json(&json!({"body": text})),
            Plugin::JiraComment {} => request.json(&json!({"body": {
                "type": "doc", "version": 1,
                "content": [{"type": "paragraph", "content": [{"type": "text", "text": text}]}]
            }})),
            Plugin::SlackMessage { channel } => request.json(&json!({
                "channel": channel, "text": text, "mrkdwn": false, "parse": "none",
                "unfurl_links": false, "unfurl_media": false
            })),
            Plugin::MastodonStatus { visibility } => {
                request.json(&json!({"status": text, "visibility": visibility}))
            }
        };
        let response = request.send().await.map_err(crate::upstream_error)?;
        if matches!(self.plugin, Plugin::LinkedInPost { .. }) {
            return if response.status() == StatusCode::CREATED
                && response
                    .headers()
                    .get("x-restli-id")
                    .is_some_and(|v| !v.is_empty())
            {
                Ok(())
            } else {
                Err(BAD)
            };
        }
        let data = crate::provider_http::success_json(response).await?;
        let ok = match self.plugin {
            Plugin::GithubComment {} => data["id"].as_u64().is_some_and(|n| n > 0),
            Plugin::FacebookPage {} => data["id"].as_str().is_some_and(|s| {
                s.split_once('_')
                    .is_some_and(|(p, n)| Some(p) == self.page && decimal(n))
            }),
            Plugin::SlackMessage { channel } => {
                data["ok"] == true
                    && data["channel"] == *channel
                    && data["ts"].as_str().is_some_and(|ts| !ts.is_empty())
            }
            Plugin::XPost {} => data["data"]["id"].as_str().is_some_and(decimal),
            _ => data["id"].as_str().is_some_and(decimal),
        };
        ok.then_some(()).ok_or(BAD)
    }
}
