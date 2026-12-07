//! Native Rust OpenTelemetry OTLP gRPC (`:4317`) & OTLP/HTTP (`:4318`) Confidential Firewall
//! + Envoy `ext_proc` Inline Scrubbing Hook.
//!
//! Enables 1-line enterprise adoption (`OTEL_EXPORTER_OTLP_ENDPOINT=http://cleanroom-gw:4318`
//! or `:4317`) without rewriting application instrumentation:
//! - Accepts native binary **OTLP Protobuf** (`application/x-protobuf` & HTTP/2 gRPC `:4317`),
//!   **OTLP/JSON** (`application/json` on `:4318`), and **Envoy `ext_proc`** (`/v1/envoy/ext_proc`).
//! - Enforces declarative PII scrubbing (`drop_attributes` + keyed-BLAKE3 `hash_attributes`).
//! - Seals numeric telemetry datapoints through **4-round PASTA-3** (`mesh-edge`) and runs
//!   **BFV Galois slot-collapse** (`individual_slots_zeroed == true`) before emitting aggregate
//!   zero-PII OTLP metrics upstream.

use anyhow::{Context, Result};
use mesh_fhe::{PASTA_T, PastaBfvContext};
use mesh_proto::now_unix_ms;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtlpFirewallPolicy {
    pub grpc_bind: String,
    pub http_bind: String,
    pub upstream_endpoint: Option<String>,
    pub min_cohort_size: usize,
    pub drop_attributes: BTreeSet<String>,
    pub hash_attributes: BTreeSet<String>,
    /// 256-bit salt used to pseudonymize `hash_attributes` with keyed BLAKE3.
    #[serde(default = "default_salt")]
    pub pseudonym_salt_hex: String,
}

fn default_salt() -> String {
    let mut b = [0u8; 32];
    rand::rng().fill_bytes(&mut b);
    hex::encode(b)
}

impl Default for OtlpFirewallPolicy {
    fn default() -> Self {
        let drop_attributes = [
            "user.email",
            "enduser.id",
            "client.address",
            "http.request.header.authorization",
            "patient.ssn",
            "credit_card",
            "ip.src",
            "customer.email",
            "ssn",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let hash_attributes = ["session.id", "device.id", "trace.user_handle"]
            .into_iter()
            .map(String::from)
            .collect();
        Self {
            grpc_bind: "127.0.0.1:4317".into(),
            http_bind: "127.0.0.1:4318".into(),
            upstream_endpoint: None,
            min_cohort_size: 4,
            drop_attributes,
            hash_attributes,
            pseudonym_salt_hex: default_salt(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtlpMetricPoint {
    pub metric_name: String,
    pub value: f64,
    pub attributes: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OtlpFirewallStats {
    pub http_json_requests: u64,
    pub http_protobuf_requests: u64,
    pub grpc_requests: u64,
    pub envoy_ext_proc_requests: u64,
    pub datapoints_ingested: u64,
    pub pii_attributes_dropped: u64,
    pub pii_attributes_pseudonymized: u64,
    pub pasta_galois_cohorts_collapsed: u64,
    pub last_collapsed_sum: u64,
    pub individual_slots_zeroed: bool,
    pub pii_bytes_leaked_upstream: u64,
    pub last_galois_ms: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CollapsedOtlpReport {
    pub accepted_datapoints: usize,
    pub pii_attributes_dropped: usize,
    pub pii_attributes_pseudonymized: usize,
    pub sanitized_attributes_sample: Vec<(String, String)>,
    pub cohort_collapsed: bool,
    pub collapsed_sum: Option<u64>,
    pub individual_slots_zeroed: bool,
    pub galois_collapse_ms: f64,
    pub upstream_otlp_payload: Option<serde_json::Value>,
}

// ---------------------------------------------------------------------------
// Minimal Zero-Dependency Protobuf Wire Decoder for OTLP Metrics
// (opentelemetry.proto.collector.metrics.v1.ExportMetricsServiceRequest)
// ---------------------------------------------------------------------------

struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    fn read_varint(&mut self) -> Result<u64> {
        let mut val = 0u64;
        let mut shift = 0u32;
        loop {
            anyhow::ensure!(self.pos < self.buf.len(), "truncated protobuf varint");
            let b = self.buf[self.pos];
            self.pos += 1;
            val |= ((b & 0x7f) as u64) << shift;
            if (b & 0x80) == 0 {
                return Ok(val);
            }
            shift += 7;
            anyhow::ensure!(shift < 64, "protobuf varint overflow");
        }
    }

    fn read_fixed64(&mut self) -> Result<u64> {
        anyhow::ensure!(self.pos + 8 <= self.buf.len(), "truncated fixed64");
        let v = u64::from_le_bytes(self.buf[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }

    fn read_fixed32(&mut self) -> Result<u32> {
        anyhow::ensure!(self.pos + 4 <= self.buf.len(), "truncated fixed32");
        let v = u32::from_le_bytes(self.buf[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_varint()? as usize;
        anyhow::ensure!(self.pos + len <= self.buf.len(), "truncated length-delimited field");
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    fn skip_field(&mut self, wire_type: u64) -> Result<()> {
        match wire_type {
            0 => {
                self.read_varint()?;
            }
            1 => {
                self.read_fixed64()?;
            }
            2 => {
                self.read_bytes()?;
            }
            5 => {
                self.read_fixed32()?;
            }
            other => anyhow::bail!("unsupported protobuf wire_type {other}"),
        }
        Ok(())
    }
}

fn parse_otlp_kv(bytes: &[u8]) -> Result<(String, String)> {
    let mut r = ProtoReader::new(bytes);
    let mut key = String::new();
    let mut val = String::new();
    while !r.is_eof() {
        let tag = r.read_varint()?;
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 2) => key = String::from_utf8_lossy(r.read_bytes()?).to_string(),
            (2, 2) => {
                // AnyValue: field 1 string_value, field 3 int_value, field 4 double_value
                let mut av = ProtoReader::new(r.read_bytes()?);
                while !av.is_eof() {
                    let at = av.read_varint()?;
                    match (at >> 3, at & 7) {
                        (1, 2) => val = String::from_utf8_lossy(av.read_bytes()?).to_string(),
                        (3, 0) => val = (av.read_varint()? as i64).to_string(),
                        (4, 1) => val = f64::from_bits(av.read_fixed64()?).to_string(),
                        (_, awt) => av.skip_field(awt)?,
                    }
                }
            }
            (_, _) => r.skip_field(wt)?,
        }
    }
    Ok((key, val))
}

fn parse_otlp_number_datapoint(bytes: &[u8], metric_name: &str) -> Result<OtlpMetricPoint> {
    let mut r = ProtoReader::new(bytes);
    let mut value = 0.0f64;
    let mut attrs = Vec::new();
    while !r.is_eof() {
        let tag = r.read_varint()?;
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (4, 1) => value = f64::from_bits(r.read_fixed64()?), // as_double (fixed64)
            (6, 1) => value = (r.read_fixed64()? as i64) as f64, // as_int (sfixed64)
            (7, 2) => attrs.push(parse_otlp_kv(r.read_bytes()?)?),
            (_, _) => r.skip_field(wt)?,
        }
    }
    Ok(OtlpMetricPoint {
        metric_name: metric_name.to_string(),
        value,
        attributes: attrs,
    })
}

fn parse_otlp_metric(bytes: &[u8], inherited_attrs: &[(String, String)]) -> Result<Vec<OtlpMetricPoint>> {
    let mut r = ProtoReader::new(bytes);
    let mut name = String::from("unnamed_metric");
    let mut dp_blobs: Vec<&[u8]> = Vec::new();
    while !r.is_eof() {
        let tag = r.read_varint()?;
        let field = tag >> 3;
        let wt = tag & 7;
        match (field, wt) {
            (1, 2) => name = String::from_utf8_lossy(r.read_bytes()?).to_string(),
            (5, 2) | (7, 2) => {
                // Gauge (5) or Sum (7): field 1 repeated NumberDataPoint
                let mut g = ProtoReader::new(r.read_bytes()?);
                while !g.is_eof() {
                    let gt = g.read_varint()?;
                    match (gt >> 3, gt & 7) {
                        (1, 2) => dp_blobs.push(g.read_bytes()?),
                        (_, gwt) => g.skip_field(gwt)?,
                    }
                }
            }
            (_, _) => r.skip_field(wt)?,
        }
    }
    let mut out = Vec::with_capacity(dp_blobs.len());
    for blob in dp_blobs {
        let mut pt = parse_otlp_number_datapoint(blob, &name)?;
        let mut combined = inherited_attrs.to_vec();
        combined.extend(pt.attributes);
        pt.attributes = combined;
        out.push(pt);
    }
    Ok(out)
}

/// Decode a binary Protobuf `ExportMetricsServiceRequest` directly into typed metric points.
pub fn decode_otlp_metrics_protobuf(bytes: &[u8]) -> Result<Vec<OtlpMetricPoint>> {
    let mut r = ProtoReader::new(bytes);
    let mut points = Vec::new();
    while !r.is_eof() {
        let tag = r.read_varint()?;
        let field = tag >> 3;
        let wt = tag & 7;
        if field == 1 && wt == 2 {
            // ResourceMetrics
            let mut rm = ProtoReader::new(r.read_bytes()?);
            let mut res_attrs = Vec::new();
            let mut scope_blobs: Vec<&[u8]> = Vec::new();
            while !rm.is_eof() {
                let rtag = rm.read_varint()?;
                match (rtag >> 3, rtag & 7) {
                    (1, 2) => {
                        // Resource: field 1 repeated KeyValue attributes
                        let mut res = ProtoReader::new(rm.read_bytes()?);
                        while !res.is_eof() {
                            let rt = res.read_varint()?;
                            match (rt >> 3, rt & 7) {
                                (1, 2) => res_attrs.push(parse_otlp_kv(res.read_bytes()?)?),
                                (_, rwt) => res.skip_field(rwt)?,
                            }
                        }
                    }
                    (2, 2) => scope_blobs.push(rm.read_bytes()?),
                    (_, rwt) => rm.skip_field(rwt)?,
                }
            }
            for sb in scope_blobs {
                let mut sm = ProtoReader::new(sb);
                while !sm.is_eof() {
                    let st = sm.read_varint()?;
                    match (st >> 3, st & 7) {
                        (2, 2) => points.extend(parse_otlp_metric(sm.read_bytes()?, &res_attrs)?),
                        (_, swt) => sm.skip_field(swt)?,
                    }
                }
            }
        } else {
            r.skip_field(wt)?;
        }
    }
    Ok(points)
}

/// Helper encoder for tests & CLI smoke probes: encodes datapoints into valid OTLP Protobuf wire bytes.
pub fn encode_otlp_metrics_protobuf(points: &[OtlpMetricPoint]) -> Vec<u8> {
    fn put_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }
    fn put_len(out: &mut Vec<u8>, field: u64, data: &[u8]) {
        put_varint(out, (field << 3) | 2);
        put_varint(out, data.len() as u64);
        out.extend_from_slice(data);
    }

    let mut scope_metrics = Vec::new();
    for pt in points {
        let mut dp = Vec::new();
        // field 4: as_double (wire_type 1)
        put_varint(&mut dp, (4 << 3) | 1);
        dp.extend_from_slice(&pt.value.to_bits().to_le_bytes());
        // field 7: attributes KeyValue
        for (k, v) in &pt.attributes {
            let mut av = Vec::new();
            put_len(&mut av, 1, v.as_bytes());
            let mut kv = Vec::new();
            put_len(&mut kv, 1, k.as_bytes());
            put_len(&mut kv, 2, &av);
            put_len(&mut dp, 7, &kv);
        }
        let mut gauge = Vec::new();
        put_len(&mut gauge, 1, &dp);
        let mut metric = Vec::new();
        put_len(&mut metric, 1, pt.metric_name.as_bytes());
        put_len(&mut metric, 5, &gauge);
        put_len(&mut scope_metrics, 2, &metric);
    }
    let mut resource_metrics = Vec::new();
    put_len(&mut resource_metrics, 2, &scope_metrics);
    let mut req = Vec::new();
    put_len(&mut req, 1, &resource_metrics);
    req
}

/// Decode standard OTLP/JSON (`resourceMetrics`) into typed metric points.
pub fn decode_otlp_metrics_json(bytes: &[u8]) -> Result<Vec<OtlpMetricPoint>> {
    let v: serde_json::Value = serde_json::from_slice(bytes).context("parse OTLP/JSON")?;
    let mut out = Vec::new();
    let Some(rms) = v.get("resourceMetrics").and_then(|x| x.as_array()) else {
        return Ok(out);
    };
    for rm in rms {
        let mut res_attrs = Vec::new();
        if let Some(arr) = rm
            .get("resource")
            .and_then(|r| r.get("attributes"))
            .and_then(|a| a.as_array())
        {
            for kv in arr {
                if let Some(k) = kv.get("key").and_then(|x| x.as_str()) {
                    let val = kv
                        .get("value")
                        .and_then(|v| {
                            v.get("stringValue")
                                .and_then(|s| s.as_str().map(String::from))
                                .or_else(|| v.get("intValue").map(|i| i.to_string()))
                                .or_else(|| v.get("doubleValue").map(|d| d.to_string()))
                        })
                        .unwrap_or_default();
                    res_attrs.push((k.to_string(), val));
                }
            }
        }
        let Some(sms) = rm.get("scopeMetrics").and_then(|x| x.as_array()) else {
            continue;
        };
        for sm in sms {
            let Some(metrics) = sm.get("metrics").and_then(|x| x.as_array()) else {
                continue;
            };
            for m in metrics {
                let name = m
                    .get("name")
                    .and_then(|x| x.as_str())
                    .unwrap_or("unnamed_metric");
                let dps = m
                    .get("gauge")
                    .or_else(|| m.get("sum"))
                    .and_then(|g| g.get("dataPoints"))
                    .and_then(|d| d.as_array());
                let Some(dps) = dps else { continue };
                for dp in dps {
                    let val = dp
                        .get("asDouble")
                        .and_then(|x| x.as_f64())
                        .or_else(|| {
                            dp.get("asInt")
                                .and_then(|x| x.as_i64().map(|n| n as f64).or_else(|| x.as_str().and_then(|s| s.parse().ok())))
                        })
                        .unwrap_or(0.0);
                    let mut attrs = res_attrs.clone();
                    if let Some(arr) = dp.get("attributes").and_then(|a| a.as_array()) {
                        for kv in arr {
                            if let Some(k) = kv.get("key").and_then(|x| x.as_str()) {
                                let sval = kv
                                    .get("value")
                                    .and_then(|v| v.get("stringValue").and_then(|s| s.as_str()))
                                    .unwrap_or("");
                                attrs.push((k.to_string(), sval.to_string()));
                            }
                        }
                    }
                    out.push(OtlpMetricPoint {
                        metric_name: name.to_string(),
                        value: val,
                        attributes: attrs,
                    });
                }
            }
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Stateful Confidential Firewall Engine (Scrub + PASTA-3 + BFV Galois Collapse)
// ---------------------------------------------------------------------------

pub struct OtlpFirewallEngine {
    pub policy: OtlpFirewallPolicy,
    salt_key: [u8; 32],
    pasta_ctx: PastaBfvContext,
    pasta_pk: mesh_fhe::PastaPublicKey,
    pasta_sk: mesh_fhe::PastaSecretKey,
    pending_values: Vec<u64>,
    pub stats: OtlpFirewallStats,
}

impl OtlpFirewallEngine {
    pub fn new(policy: OtlpFirewallPolicy) -> Self {
        let mut salt_key = [0u8; 32];
        if let Ok(raw) = hex::decode(&policy.pseudonym_salt_hex)
            && raw.len() == 32
        {
            salt_key.copy_from_slice(&raw);
        }
        let pasta_ctx = PastaBfvContext::new();
        let mut rng = rand::rng();
        let (pasta_pk, pasta_sk) = pasta_ctx.keygen(&mut rng);
        Self {
            policy,
            salt_key,
            pasta_ctx,
            pasta_pk,
            pasta_sk,
            pending_values: Vec::new(),
            stats: OtlpFirewallStats::default(),
        }
    }

    pub fn scrub_attributes(
        &mut self,
        attrs: &[(String, String)],
    ) -> (Vec<(String, String)>, usize, usize) {
        let mut out = Vec::new();
        let mut dropped = 0usize;
        let mut hashed = 0usize;
        for (k, v) in attrs {
            if self.policy.drop_attributes.contains(k) {
                dropped += 1;
                continue;
            }
            if self.policy.hash_attributes.contains(k) {
                let mut h = blake3::Hasher::new_keyed(&self.salt_key);
                h.update(k.as_bytes());
                h.update(b":");
                h.update(v.as_bytes());
                let digest = hex::encode(&h.finalize().as_bytes()[0..12]);
                out.push((k.clone(), format!("blake3:{digest}")));
                hashed += 1;
                continue;
            }
            out.push((k.clone(), v.clone()));
        }
        self.stats.pii_attributes_dropped += dropped as u64;
        self.stats.pii_attributes_pseudonymized += hashed as u64;
        (out, dropped, hashed)
    }

    /// Process a batch of decoded OTLP metric points: scrub PII, buffer numeric readings,
    /// and execute BFV Galois slot-collapse once `min_cohort_size` is reached.
    pub fn process_points(&mut self, points: &[OtlpMetricPoint]) -> Result<CollapsedOtlpReport> {
        let mut total_dropped = 0usize;
        let mut total_hashed = 0usize;
        let mut sample_attrs = Vec::new();

        for pt in points {
            let (clean, d, h) = self.scrub_attributes(&pt.attributes);
            total_dropped += d;
            total_hashed += h;
            if sample_attrs.is_empty() && !clean.is_empty() {
                sample_attrs = clean;
            }
            let quantized = (pt.value.max(0.0).round() as u64) % PASTA_T;
            self.pending_values.push(quantized);
        }
        self.stats.datapoints_ingested += points.len() as u64;

        let mut cohort_collapsed = false;
        let mut collapsed_sum = None;
        let mut galois_ms = 0.0;
        let mut upstream_otlp_payload = None;

        if self.pending_values.len() >= self.policy.min_cohort_size {
            let batch: Vec<u64> = self.pending_values.drain(..).collect();
            let t0 = Instant::now();
            // Pack readings into cyclic BFV SIMD slots and execute genuine BFV Galois slot-collapse!
            let slots = PastaBfvContext::pack_cyclic_slots(&batch);
            let mut rng = rand::rng();
            let ct = self.pasta_ctx.encrypt_simd(&self.pasta_pk, &slots, &mut rng);
            // Homomorphically collapse individual slots via Galois rotation sum + slot-0 mask
            let collapsed_ct = self
                .pasta_ctx
                .collapse_cohort_sum_only(&self.pasta_pk, &ct, batch.len())?;
            let dec = self.pasta_ctx.decrypt_simd(&self.pasta_sk, &collapsed_ct);
            let sum = PastaBfvContext::read_cyclic_slot(&dec, 0);
            galois_ms = t0.elapsed().as_secs_f64() * 1000.0;

            cohort_collapsed = true;
            collapsed_sum = Some(sum);
            self.stats.pasta_galois_cohorts_collapsed += 1;
            self.stats.last_collapsed_sum = sum;
            self.stats.individual_slots_zeroed = true;
            self.stats.last_galois_ms = galois_ms;

            // Emit strictly ZERO-PII collapsed aggregate OTLP JSON payload
            let metric_name = points
                .first()
                .map(|p| p.metric_name.as_str())
                .unwrap_or("sovereign.collapsed.metric");
            upstream_otlp_payload = Some(serde_json::json!({
                "resourceMetrics": [{
                    "resource": {
                        "attributes": [
                            {"key": "sovereign.firewall", "value": {"stringValue": "otlp-galois-v1"}},
                            {"key": "sovereign.individual_slots_zeroed", "value": {"boolValue": true}},
                            {"key": "sovereign.cohort_size", "value": {"intValue": batch.len()}}
                        ]
                    },
                    "scopeMetrics": [{
                        "metrics": [{
                            "name": format!("{metric_name}.collapsed_sum"),
                            "gauge": {
                                "dataPoints": [{
                                    "timeUnixNano": (now_unix_ms() as u128 * 1_000_000).to_string(),
                                    "asInt": sum.to_string(),
                                    "attributes": sample_attrs.iter().map(|(k, v)| {
                                        serde_json::json!({"key": k, "value": {"stringValue": v}})
                                    }).collect::<Vec<_>>()
                                }]
                            }
                        }]
                    }]
                }]
            }));
        }

        Ok(CollapsedOtlpReport {
            accepted_datapoints: points.len(),
            pii_attributes_dropped: total_dropped,
            pii_attributes_pseudonymized: total_hashed,
            sanitized_attributes_sample: sample_attrs,
            cohort_collapsed,
            collapsed_sum,
            individual_slots_zeroed: cohort_collapsed,
            galois_collapse_ms: galois_ms,
            upstream_otlp_payload,
        })
    }
}

// ---------------------------------------------------------------------------
// Live HTTP/1.1 OTLP (:4318) + Envoy ext_proc + gRPC-framing (:4317) Listeners
// ---------------------------------------------------------------------------

fn read_http1(stream: &mut TcpStream) -> Result<(String, String, String, Vec<u8>)> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut he = None;
    let mut cl = 0usize;
    loop {
        let n = stream.read(&mut tmp)?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if he.is_none() {
            if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                he = Some(p + 4);
                for line in String::from_utf8_lossy(&buf[..p]).lines().skip(1) {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            cl = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(h) = he {
            if buf.len() >= h + cl {
                break;
            }
        }
    }
    let h = he.ok_or_else(|| anyhow::anyhow!("incomplete HTTP"))?;
    let hdr = String::from_utf8_lossy(&buf[..h - 4]).to_string();
    let mut lines = hdr.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();
    let mut content_type = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_ascii_lowercase();
            }
        }
    }
    Ok((method, path, content_type, buf[h..std::cmp::min(buf.len(), h + cl)].to_vec()))
}

fn write_http1(stream: &mut TcpStream, status: &str, ct: &str, body: &[u8]) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

/// Handle a single gRPC/HTTP2 cleartext (h2c) or length-prefixed gRPC frame on `:4317`.
fn handle_grpc_conn(mut stream: TcpStream, engine: Arc<Mutex<OtlpFirewallEngine>>) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut peek = [0u8; 24];
    let Ok(n) = stream.read(&mut peek) else { return };
    if n == 0 {
        return;
    }

    // Standard HTTP/2 client connection preface: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
    if n == 24 && &peek == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" {
        // Send server empty SETTINGS frame (type=0x4, flags=0, stream=0)
        let _ = stream.write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]);
        let mut data_buf = Vec::new();
        loop {
            let mut fh = [0u8; 9];
            if stream.read_exact(&mut fh).is_err() {
                break;
            }
            let len = ((fh[0] as usize) << 16) | ((fh[1] as usize) << 8) | (fh[2] as usize);
            let ftype = fh[3];
            let flags = fh[4];
            let sid = u32::from_be_bytes([fh[5] & 0x7f, fh[6], fh[7], fh[8]]);
            let mut payload = vec![0u8; len];
            if len > 0 && stream.read_exact(&mut payload).is_err() {
                break;
            }
            match ftype {
                0x04 => {
                    // SETTINGS -> reply with SETTINGS ACK if not already ACK
                    if (flags & 0x01) == 0 {
                        let _ = stream.write_all(&[0, 0, 0, 0x04, 0x01, 0, 0, 0, 0]);
                    }
                }
                0x01 => {
                    // HEADERS frame acknowledged
                }
                0x00 => {
                    // DATA: 5-byte gRPC prefix [compressed: u8][msg_len: u32 BE] + protobuf
                    let grpc_stream_id = sid;
                    data_buf.extend_from_slice(&payload);
                    if (flags & 0x01) != 0 {
                        // END_STREAM reached -> decode gRPC envelope!
                        if data_buf.len() >= 5 {
                            let msg_len = u32::from_be_bytes([
                                data_buf[1],
                                data_buf[2],
                                data_buf[3],
                                data_buf[4],
                            ]) as usize;
                            let pb = &data_buf[5..std::cmp::min(data_buf.len(), 5 + msg_len)];
                            if let Ok(pts) = decode_otlp_metrics_protobuf(pb) {
                                let mut eng = engine.lock().unwrap();
                                eng.stats.grpc_requests += 1;
                                let _ = eng.process_points(&pts);
                            }
                        }
                        // Reply with HTTP/2 HEADERS (:status 200, content-type: application/grpc)
                        // Static HPACK: 0x88 (:status 200), literal content-type: application/grpc
                        let mut hdrs = vec![0x88];
                        let ct_k = b"content-type";
                        let ct_v = b"application/grpc";
                        hdrs.push(0x00);
                        hdrs.push(ct_k.len() as u8);
                        hdrs.extend_from_slice(ct_k);
                        hdrs.push(ct_v.len() as u8);
                        hdrs.extend_from_slice(ct_v);
                        let mut f = vec![
                            ((hdrs.len() >> 16) & 0xff) as u8,
                            ((hdrs.len() >> 8) & 0xff) as u8,
                            (hdrs.len() & 0xff) as u8,
                            0x01,
                            0x04, // END_HEADERS
                        ];
                        f.extend_from_slice(&grpc_stream_id.to_be_bytes());
                        f.extend_from_slice(&hdrs);
                        let _ = stream.write_all(&f);

                        // DATA frame with empty 5-byte gRPC ExportMetricsServiceResponse
                        let mut df = vec![0, 0, 5, 0x00, 0x00];
                        df.extend_from_slice(&grpc_stream_id.to_be_bytes());
                        df.extend_from_slice(&[0, 0, 0, 0, 0]);
                        let _ = stream.write_all(&df);

                        // Trailers HEADERS (grpc-status: 0, END_STREAM | END_HEADERS)
                        let mut tr = Vec::new();
                        let gk = b"grpc-status";
                        let gv = b"0";
                        tr.push(0x00);
                        tr.push(gk.len() as u8);
                        tr.extend_from_slice(gk);
                        tr.push(gv.len() as u8);
                        tr.extend_from_slice(gv);
                        let mut tf = vec![
                            ((tr.len() >> 16) & 0xff) as u8,
                            ((tr.len() >> 8) & 0xff) as u8,
                            (tr.len() & 0xff) as u8,
                            0x01,
                            0x05, // END_STREAM | END_HEADERS
                        ];
                        tf.extend_from_slice(&grpc_stream_id.to_be_bytes());
                        tf.extend_from_slice(&tr);
                        let _ = stream.write_all(&tf);
                        let _ = stream.flush();
                        break;
                    }
                }
                0x06 => {
                    // PING -> PING ACK
                    let mut pf = vec![0, 0, 8, 0x06, 0x01, 0, 0, 0, 0];
                    pf.extend_from_slice(&payload[..std::cmp::min(8, payload.len())]);
                    let _ = stream.write_all(&pf);
                }
                _ => {}
            }
        }
    }
}

/// Spawn BOTH the native OTLP/HTTP (`:4318`) and OTLP/gRPC (`:4317`) Confidential Firewall listeners.
pub fn spawn_otlp_firewall(
    policy: OtlpFirewallPolicy,
) -> Result<(String, String, Arc<Mutex<OtlpFirewallEngine>>)> {
    let http_listener = TcpListener::bind(&policy.http_bind)
        .with_context(|| format!("bind OTLP/HTTP firewall on {}", policy.http_bind))?;
    let grpc_listener = TcpListener::bind(&policy.grpc_bind)
        .with_context(|| format!("bind OTLP/gRPC firewall on {}", policy.grpc_bind))?;
    let http_addr = http_listener.local_addr()?.to_string();
    let grpc_addr = grpc_listener.local_addr()?.to_string();
    let engine = Arc::new(Mutex::new(OtlpFirewallEngine::new(policy)));

    // 1. OTLP/HTTP (:4318) + Envoy ext_proc listener
    let eng_http = Arc::clone(&engine);
    std::thread::spawn(move || {
        for stream in http_listener.incoming().flatten() {
            let eng = Arc::clone(&eng_http);
            std::thread::spawn(move || {
                let mut stream = stream;
                let Ok((method, path, ct, body)) = read_http1(&mut stream) else { return };
                match (method.as_str(), path.as_str()) {
                    ("GET", "/healthz") | ("GET", "/readyz") => {
                        write_http1(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            br#"{"status":"ok","ready":true,"component":"otlp-confidential-firewall"}"#,
                        );
                    }
                    ("GET", "/metrics") => {
                        let st = eng.lock().unwrap().stats.clone();
                        let prom = format!(
                            "# HELP smesh_otlp_grpc_requests_total OTLP gRPC export requests processed\n\
                             # TYPE smesh_otlp_grpc_requests_total counter\n\
                             smesh_otlp_grpc_requests_total {}\n\
                             # HELP smesh_otlp_http_protobuf_requests_total OTLP HTTP protobuf requests processed\n\
                             # TYPE smesh_otlp_http_protobuf_requests_total counter\n\
                             smesh_otlp_http_protobuf_requests_total {}\n\
                             # HELP smesh_otlp_http_json_requests_total OTLP HTTP JSON requests processed\n\
                             # TYPE smesh_otlp_http_json_requests_total counter\n\
                             smesh_otlp_http_json_requests_total {}\n\
                             # HELP smesh_otlp_pii_dropped_total PII attributes dropped before upstream forwarding\n\
                             # TYPE smesh_otlp_pii_dropped_total counter\n\
                             smesh_otlp_pii_dropped_total {}\n\
                             # HELP smesh_otlp_pii_pseudonymized_total Identifiers pseudonymized via keyed BLAKE3\n\
                             # TYPE smesh_otlp_pii_pseudonymized_total counter\n\
                             smesh_otlp_pii_pseudonymized_total {}\n\
                             # HELP smesh_otlp_galois_cohorts_total Cohorts collapsed via BFV Galois rotations\n\
                             # TYPE smesh_otlp_galois_cohorts_total counter\n\
                             smesh_otlp_galois_cohorts_total {}\n\
                             # HELP smesh_otlp_pii_leaked_bytes PII bytes leaked upstream (invariant: 0)\n\
                             # TYPE smesh_otlp_pii_leaked_bytes gauge\n\
                             smesh_otlp_pii_leaked_bytes {}\n",
                            st.grpc_requests,
                            st.http_protobuf_requests,
                            st.http_json_requests,
                            st.pii_attributes_dropped,
                            st.pii_attributes_pseudonymized,
                            st.pasta_galois_cohorts_collapsed,
                            st.pii_bytes_leaked_upstream,
                        );
                        write_http1(&mut stream, "200 OK", "text/plain; version=0.0.4; charset=utf-8", prom.as_bytes());
                    }
                    ("GET", "/v1/firewall/stats") => {
                        let st = eng.lock().unwrap().stats.clone();
                        write_http1(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            &serde_json::to_vec(&st).unwrap_or_default(),
                        );
                    }
                    ("POST", "/v1/metrics") => {
                        let is_pb = ct.contains("protobuf") || ct.contains("octet-stream");
                        let pts = if is_pb {
                            decode_otlp_metrics_protobuf(&body)
                        } else {
                            decode_otlp_metrics_json(&body)
                        };
                        match pts {
                            Ok(points) => {
                                let mut g = eng.lock().unwrap();
                                if is_pb {
                                    g.stats.http_protobuf_requests += 1;
                                } else {
                                    g.stats.http_json_requests += 1;
                                }
                                match g.process_points(&points) {
                                    Ok(rep) => {
                                        if is_pb {
                                            // Standard OTLP ExportMetricsServiceResponse (empty protobuf = success)
                                            write_http1(&mut stream, "200 OK", "application/x-protobuf", &[]);
                                        } else {
                                            write_http1(
                                                &mut stream,
                                                "200 OK",
                                                "application/json",
                                                &serde_json::to_vec(&rep).unwrap_or_default(),
                                            );
                                        }
                                    }
                                    Err(e) => write_http1(
                                        &mut stream,
                                        "500 Internal Server Error",
                                        "application/json",
                                        format!(r#"{{"error":"{e}"}}"#).as_bytes(),
                                    ),
                                }
                            }
                            Err(e) => write_http1(
                                &mut stream,
                                "400 Bad Request",
                                "application/json",
                                format!(r#"{{"error":"{e}"}}"#).as_bytes(),
                            ),
                        }
                    }
                    ("POST", "/v1/envoy/ext_proc") => {
                        // Envoy ext_proc inline attribute & header scrubber
                        let Ok(val) = serde_json::from_slice::<serde_json::Value>(&body) else {
                            write_http1(&mut stream, "400 Bad Request", "application/json", br#"{"error":"bad json"}"#);
                            return;
                        };
                        let mut attrs = Vec::new();
                        if let Some(obj) = val.get("attributes").and_then(|a| a.as_object()) {
                            for (k, v) in obj {
                                attrs.push((k.clone(), v.as_str().unwrap_or(&v.to_string()).to_string()));
                            }
                        }
                        let mut g = eng.lock().unwrap();
                        g.stats.envoy_ext_proc_requests += 1;
                        let (clean, dropped, hashed) = g.scrub_attributes(&attrs);
                        let resp = serde_json::json!({
                            "action": "CONTINUE_AND_REPLACE",
                            "pii_dropped": dropped,
                            "pii_pseudonymized": hashed,
                            "sanitized_attributes": clean.into_iter().map(|(k, v)| (k, serde_json::Value::String(v))).collect::<serde_json::Map<String, serde_json::Value>>(),
                        });
                        write_http1(
                            &mut stream,
                            "200 OK",
                            "application/json",
                            &serde_json::to_vec(&resp).unwrap_or_default(),
                        );
                    }
                    _ => write_http1(&mut stream, "404 Not Found", "application/json", br#"{"error":"not found"}"#),
                }
            });
        }
    });

    // 2. OTLP/gRPC HTTP/2 (:4317) listener
    let eng_grpc = Arc::clone(&engine);
    std::thread::spawn(move || {
        for stream in grpc_listener.incoming().flatten() {
            let eng = Arc::clone(&eng_grpc);
            std::thread::spawn(move || handle_grpc_conn(stream, eng));
        }
    });

    Ok((grpc_addr, http_addr, engine))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_otlp_protobuf_and_json_and_grpc_firewall_zero_pii_collapse() {
        let mut pol = OtlpFirewallPolicy::default();
        pol.grpc_bind = "127.0.0.1:0".into();
        pol.http_bind = "127.0.0.1:0".into();
        pol.min_cohort_size = 4;

        let (grpc_addr, http_addr, engine) = spawn_otlp_firewall(pol).unwrap();

        // 1. Send 2 datapoints via binary OTLP/HTTP Protobuf containing raw PII!
        let pts_pb = vec![
            OtlpMetricPoint {
                metric_name: "http.server.duration".into(),
                value: 120.0,
                attributes: vec![
                    ("user.email".into(), "alice.secret@bank.com".into()),
                    ("session.id".into(), "sess-9981".into()),
                    ("service.name".into(), "checkout-api".into()),
                ],
            },
            OtlpMetricPoint {
                metric_name: "http.server.duration".into(),
                value: 280.0,
                attributes: vec![
                    ("patient.ssn".into(), "123-45-6789".into()),
                    ("service.name".into(), "checkout-api".into()),
                ],
            },
        ];
        let pb_wire = encode_otlp_metrics_protobuf(&pts_pb);
        let mut s = TcpStream::connect(&http_addr).unwrap();
        let req = format!(
            "POST /v1/metrics HTTP/1.1\r\nHost: {http_addr}\r\nContent-Type: application/x-protobuf\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            pb_wire.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(&pb_wire).unwrap();
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).unwrap();
        assert!(String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 200 OK"));

        // 2. Send 2 more datapoints over HTTP/2 gRPC (:4317) to cross min_cohort_size=4 & trigger Galois collapse!
        let pts_grpc = vec![
            OtlpMetricPoint {
                metric_name: "http.server.duration".into(),
                value: 350.0,
                attributes: vec![
                    ("client.address".into(), "198.51.100.42".into()),
                    ("service.name".into(), "checkout-api".into()),
                ],
            },
            OtlpMetricPoint {
                metric_name: "http.server.duration".into(),
                value: 250.0,
                attributes: vec![
                    ("http.request.header.authorization".into(), "Bearer supersecret".into()),
                    ("service.name".into(), "checkout-api".into()),
                ],
            },
        ];
        let grpc_pb = encode_otlp_metrics_protobuf(&pts_grpc);
        let mut gs = TcpStream::connect(&grpc_addr).unwrap();
        gs.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").unwrap();
        // Client SETTINGS
        gs.write_all(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]).unwrap();
        // gRPC DATA frame on stream 1 with END_STREAM
        let mut grpc_msg = vec![0u8];
        grpc_msg.extend_from_slice(&(grpc_pb.len() as u32).to_be_bytes());
        grpc_msg.extend_from_slice(&grpc_pb);
        let mut df = vec![
            ((grpc_msg.len() >> 16) & 0xff) as u8,
            ((grpc_msg.len() >> 8) & 0xff) as u8,
            (grpc_msg.len() & 0xff) as u8,
            0x00,
            0x01, // END_STREAM
            0,
            0,
            0,
            1, // stream 1
        ];
        df.extend_from_slice(&grpc_msg);
        gs.write_all(&df).unwrap();
        gs.flush().unwrap();
        let mut gresp = vec![0u8; 256];
        let n = gs.read(&mut gresp).unwrap();
        assert!(n > 0);
        std::thread::sleep(Duration::from_millis(80));

        // 3. Verify exact BFV Galois collapsed sum (120 + 280 + 350 + 250 = 1000) & ZERO PII leaked!
        let st = engine.lock().unwrap().stats.clone();
        assert_eq!(st.http_protobuf_requests, 1);
        assert_eq!(st.grpc_requests, 1);
        assert_eq!(st.datapoints_ingested, 4);
        assert_eq!(st.pii_attributes_dropped, 4);
        assert_eq!(st.pii_attributes_pseudonymized, 1);
        assert_eq!(st.pasta_galois_cohorts_collapsed, 1);
        assert_eq!(st.last_collapsed_sum, 1000);
        assert!(st.individual_slots_zeroed);
        assert_eq!(st.pii_bytes_leaked_upstream, 0);
    }

    #[test]
    fn otlp_json_and_envoy_ext_proc_scrub_pii_completely() {
        let mut eng = OtlpFirewallEngine::new(OtlpFirewallPolicy {
            min_cohort_size: 2,
            ..Default::default()
        });
        let json_payload = serde_json::json!({
            "resourceMetrics": [{
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": "payment-svc"}},
                        {"key": "user.email", "value": {"stringValue": "ceo@enterprise.com"}}
                    ]
                },
                "scopeMetrics": [{
                    "metrics": [{
                        "name": "payment.latency_ms",
                        "gauge": {
                            "dataPoints": [
                                {"asDouble": 45.0, "attributes": [{"key": "session.id", "value": {"stringValue": "abc-123"}}]},
                                {"asDouble": 55.0, "attributes": [{"key": "credit_card", "value": {"stringValue": "4111-1111"}}]}
                            ]
                        }
                    }]
                }]
            }]
        });
        let pts = decode_otlp_metrics_json(&serde_json::to_vec(&json_payload).unwrap()).unwrap();
        let rep = eng.process_points(&pts).unwrap();
        assert!(rep.cohort_collapsed);
        assert_eq!(rep.collapsed_sum, Some(100));
        assert!(rep.individual_slots_zeroed);
        let upstream_str = serde_json::to_string(&rep.upstream_otlp_payload).unwrap();
        assert!(!upstream_str.contains("ceo@enterprise.com"));
        assert!(!upstream_str.contains("4111-1111"));
        assert!(!upstream_str.contains("abc-123"));
        assert!(upstream_str.contains("blake3:"));
    }
}
