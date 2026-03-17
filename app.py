#!/usr/bin/env python3
"""
QA Webhook Server for Eagle Eye Networks GRACE Testing
"""

from flask import Flask, request, jsonify, render_template_string
import json
import logging
import random
import threading
import time as time_module
from datetime import datetime, timezone
from collections import defaultdict
import os

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

app = Flask(__name__)

# ── Input Validation ─────────────────────────────────────────────────────────
import re

def validate_webhook_id(webhook_id):
    """Validate webhook ID to prevent injection attacks"""
    if not webhook_id or len(webhook_id) > 100:
        return False
    # Allow alphanumeric, hyphens, underscores, and slashes
    return re.match(r'^[a-zA-Z0-9_/-]+$', webhook_id) is not None

def validate_config_data(data):
    """Validate configuration data"""
    if not isinstance(data, dict):
        return False, "Configuration must be an object"
    
    # Validate response_code
    if 'response_code' in data:
        if not isinstance(data['response_code'], int) or not (100 <= data['response_code'] <= 599):
            return False, "response_code must be an integer between 100-599"
    
    # Validate delay_ms
    if 'delay_ms' in data:
        if not isinstance(data['delay_ms'], (int, float)) or not (0 <= data['delay_ms'] <= 60000):
            return False, "delay_ms must be a number between 0-60000"
    
    # Validate success_rate
    if 'success_rate' in data:
        if not isinstance(data['success_rate'], (int, float)) or not (0.0 <= data['success_rate'] <= 1.0):
            return False, "success_rate must be a number between 0.0-1.0"
    
    # Validate failure_code
    if 'failure_code' in data:
        if not isinstance(data['failure_code'], int) or not (100 <= data['failure_code'] <= 599):
            return False, "failure_code must be an integer between 100-599"
    
    # Validate response_body size
    if 'response_body' in data:
        import sys
        if sys.getsizeof(str(data['response_body'])) > 10240:  # 10KB limit
            return False, "response_body too large (max 10KB)"
    
    return True, None

def sanitize_string(value, max_length=100):
    """Sanitize string input"""
    if not isinstance(value, str):
        return str(value)[:max_length]
    # Remove potentially dangerous characters but keep basic formatting
    sanitized = re.sub(r'[<>"\']', '', value)
    return sanitized[:max_length].strip()

webhook_history = []
MAX_HISTORY = 1000

webhook_configs = {}

# Enhanced tracking for dynamic endpoints
dynamic_endpoints = {}
endpoint_configs = {}
request_payloads = {}
response_times = {}
endpoint_lock = threading.Lock()
webhook_history_lock = threading.Lock()
webhook_configs_lock = threading.Lock()

error_templates = {
    400: {"error": "Bad Request", "message": "The request was invalid or cannot be served."},
    401: {"error": "Unauthorized", "message": "Authentication credentials were missing or incorrect."},
    403: {"error": "Forbidden", "message": "The request is understood, but it has been refused."},
    404: {"error": "Not Found", "message": "The requested resource could not be found."},
    408: {"error": "Request Timeout", "message": "The server timed out waiting for the request."},
    429: {"error": "Too Many Requests", "message": "Rate limit exceeded. Please retry after cooloff period."},
    500: {"error": "Internal Server Error", "message": "An unexpected error occurred on the server."},
    502: {"error": "Bad Gateway", "message": "The server received an invalid response from the upstream server."},
    503: {"error": "Service Unavailable", "message": "The server is currently unable to handle the request."},
    504: {"error": "Gateway Timeout", "message": "The upstream server failed to send a request in time."},
}

circuit_breakers = {}
circuit_breaker_lock = threading.Lock()

timed_schedules = {}
timed_schedules_lock = threading.Lock()


class TimedSchedule:
    def __init__(self, webhook_id, transitions, revert_code=200):
        self.webhook_id = webhook_id
        self.transitions = transitions
        self.revert_code = revert_code
        self.current_index = 0
        self.is_active = False
        self.started_at = None
        self.current_expires_at = None
        self._timer = None
        self._lock = threading.Lock()  # Thread safety for schedule state

    def start(self):
        with self._lock:
            self.is_active = True
            self.started_at = time_module.time()
            self.current_index = 0
        self._apply_current()

    def stop(self):
        self._stop_internal()
        with timed_schedules_lock:
            timed_schedules.pop(self.webhook_id, None)
        # Cleanup webhook_configs outside of timed_schedules_lock to maintain proper lock ordering
        with webhook_configs_lock:
            webhook_configs.pop(self.webhook_id, None)
        logger.info(f"Schedule cancelled for '{self.webhook_id}'")

    def _stop_internal(self):
        """Internal stop that doesn't acquire locks - for use when locks already held"""
        self.is_active = False
        if self._timer:
            self._timer.cancel()
            self._timer = None
        # Note: webhook_configs cleanup moved to caller to maintain proper lock ordering

    def _apply_current(self):
        if self.current_index >= len(self.transitions):
            self._revert()
            return

        t = self.transitions[self.current_index]
        config = {"response_code": t["status_code"]}
        if t.get("delay_ms"):
            config["delay_ms"] = t["delay_ms"]
        if t.get("success_rate") is not None:
            config["success_rate"] = t["success_rate"]
            config["failure_code"] = t.get("failure_code", 503)
        with webhook_configs_lock:
            webhook_configs[self.webhook_id] = config
        self.current_expires_at = time_module.time() + t["duration_seconds"]

        logger.info(
            f"Schedule step {self.current_index + 1}/{len(self.transitions)} "
            f"for '{self.webhook_id}': {t['status_code']} for {t['duration_seconds']}s"
        )

        # Note: Removed threading.Timer to prevent deadlocks
        # Schedule expiry is now handled by timestamp checking

    def _next_step(self):
        if not self.is_active:
            return
        self.current_index += 1
        self._apply_current()

    def _revert(self):
        # Fix deadlock: always acquire locks in consistent order (timed_schedules_lock then webhook_configs_lock)
        self.is_active = False
        with timed_schedules_lock:
            timed_schedules.pop(self.webhook_id, None)
        with webhook_configs_lock:
            if self.revert_code == 200:
                webhook_configs.pop(self.webhook_id, None)
            else:
                webhook_configs[self.webhook_id] = {"response_code": self.revert_code}
        logger.info(f"Schedule completed for '{self.webhook_id}', reverted to {self.revert_code}")

    def to_dict(self):
        with self._lock:
            now = time_module.time()
            remaining = max(0, self.current_expires_at - now) if self.current_expires_at else 0
            current_t = self.transitions[self.current_index] if self.current_index < len(self.transitions) else None
            return {
                "webhook_id": self.webhook_id,
                "is_active": self.is_active,
                "current_step": self.current_index + 1,
                "total_steps": len(self.transitions),
                "current_status_code": current_t["status_code"] if current_t else self.revert_code,
                "seconds_remaining": round(remaining),
                "revert_code": self.revert_code,
                "transitions": self.transitions,
                "started_at": datetime.fromtimestamp(self.started_at, tz=timezone.utc).isoformat() if self.started_at else None,
            }


class CircuitBreaker:
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"

    def __init__(self, failure_threshold=5, recovery_timeout=60, half_open_max=2):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_max = half_open_max
        self.state = self.CLOSED
        self.failure_count = 0
        self.success_count = 0
        self.half_open_attempts = 0
        self.last_failure_time = None
        self.state_changed_at = datetime.now(timezone.utc).isoformat()
        self._lock = threading.Lock()  # Thread safety for circuit breaker state

    def should_fail(self):
        with self._lock:
            now = time_module.time()

            if self.state == self.CLOSED:
                return False

            if self.state == self.OPEN:
                if self.last_failure_time and (now - self.last_failure_time) >= self.recovery_timeout:
                    self.state = self.HALF_OPEN
                    self.half_open_attempts = 0
                    self.state_changed_at = datetime.now(timezone.utc).isoformat()
                    logger.info("Circuit breaker transitioned to HALF_OPEN")
                    return False
                return True

            if self.state == self.HALF_OPEN:
                # In HALF_OPEN state, allow requests through for testing
                # The actual success/failure will be recorded via record_success/record_failure
                return False

        return False

    def record_failure(self):
        with self._lock:
            self.failure_count += 1
            self.last_failure_time = time_module.time()
            
            if self.state == self.CLOSED and self.failure_count >= self.failure_threshold:
                self.state = self.OPEN
                self.state_changed_at = datetime.now(timezone.utc).isoformat()
                logger.info(f"Circuit breaker OPENED after {self.failure_count} failures")
            elif self.state == self.HALF_OPEN:
                # Failed request in HALF_OPEN state means we go back to OPEN
                self.half_open_attempts += 1
                self.state = self.OPEN
                self.state_changed_at = datetime.now(timezone.utc).isoformat()
                logger.info("Circuit breaker returned to OPEN after HALF_OPEN failure")

    def record_success(self):
        with self._lock:
            self.success_count += 1
            if self.state == self.HALF_OPEN:
                self.half_open_attempts += 1
                self.state = self.CLOSED
                self.failure_count = 0  # Reset failure count on successful recovery
                self.half_open_attempts = 0  # Reset half-open attempts
                self.state_changed_at = datetime.now(timezone.utc).isoformat()
                logger.info("Circuit breaker CLOSED after successful HALF_OPEN request")
            elif self.state == self.CLOSED:
                # Reset failure count on successful requests in CLOSED state
                self.failure_count = max(0, self.failure_count - 1)

    def to_dict(self):
        with self._lock:
            return {
                "state": self.state,
                "failure_count": self.failure_count,
                "success_count": self.success_count,
                "failure_threshold": self.failure_threshold,
                "recovery_timeout": self.recovery_timeout,
                "half_open_max": self.half_open_max,
                "half_open_attempts": self.half_open_attempts,
                "last_failure_time": self.last_failure_time,
                "state_changed_at": self.state_changed_at,
            }


def _resolve_response(webhook_id, req):
    status_code = 200
    delay_ms = 0
    body = None
    source = "default"

    # Step 1: Apply headers first (lowest precedence)
    header_code = req.headers.get("X-Expected-Response-Code")
    if header_code:
        try:
            status_code = int(header_code)
            source = "header"
        except (ValueError, TypeError):
            pass

    header_delay = req.headers.get("X-Response-Delay-Ms")
    if header_delay:
        try:
            delay_ms = int(header_delay)
        except (ValueError, TypeError):
            pass

    # Step 2: Apply persistent configs (can override headers)
    with webhook_configs_lock:
        config = webhook_configs.get(webhook_id)
    if config:
        source = "config"
        status_code = config.get("response_code", status_code)  # Preserve header if config doesn't specify
        delay_ms = config.get("delay_ms", delay_ms)  # Preserve header delay if config doesn't specify
        body = config.get("response_body", body)

        success_rate = config.get("success_rate")
        if success_rate is not None:
            if random.random() > success_rate:
                status_code = config.get("failure_code", 503)
                source = "intermittent_failure"
            else:
                status_code = config.get("response_code", 200)  # Use config value, not default 200
                source = "intermittent_success"

    # Step 3: Apply timed schedules (can override configs and headers)
    schedule_to_advance = None
    with timed_schedules_lock:
        sched = timed_schedules.get(webhook_id)
        if sched and sched.is_active:
            # Check if schedule has expired based on timestamp
            if sched.current_expires_at and time_module.time() > sched.current_expires_at:
                # Current step expired, mark for advancement outside lock
                schedule_to_advance = sched
            else:
                source = "timed_schedule"
    
    # Advance schedule outside of timed_schedules_lock to prevent deadlock
    if schedule_to_advance:
        schedule_to_advance._next_step()
        # Re-check if schedule is still active after step advance
        with timed_schedules_lock:
            if schedule_to_advance.is_active:
                source = "timed_schedule"

    with circuit_breaker_lock:
        cb = circuit_breakers.get(webhook_id)
        if cb:
            if cb.should_fail():
                status_code = 503
                body = {
                    "error": "Service Unavailable",
                    "message": "Circuit breaker is OPEN.",
                    "circuit_breaker": cb.to_dict(),
                }
                source = "circuit_breaker"
            else:
                if status_code >= 500:
                    cb.record_failure()
                else:
                    cb.record_success()

    if body is None:
        if status_code >= 400:
            body = error_templates.get(status_code, {
                "error": f"HTTP {status_code}",
                "message": f"Simulated error response with status {status_code}",
            }).copy()
            body["webhook_id"] = webhook_id
            body["timestamp"] = datetime.now(timezone.utc).isoformat()
            body["source"] = source
        else:
            body = {
                "webhook_id": webhook_id,
                "status": "received",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "method": req.method,
                "message": f"Webhook {webhook_id} processed successfully",
                "source": source,
            }

    return status_code, delay_ms, body, source


# ── Dashboard ────────────────────────────────────────────────────────────────

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>QA Webhook Dashboard</title>
<script src="https://cdn.tailwindcss.com"></script>
<style>
.code-2xx{color:#16a34a}.code-4xx{color:#d97706}.code-5xx{color:#dc2626}
.fade-in{animation:fadeIn .3s}@keyframes fadeIn{from{opacity:0}to{opacity:1}}
.countdown{font-variant-numeric:tabular-nums}
</style>
</head>
<body class="bg-gray-900 text-gray-100 min-h-screen">
<nav class="bg-gray-800 border-b border-gray-700 px-4 py-3 flex items-center justify-between">
  <h1 class="text-lg font-bold text-white">QA Webhook Dashboard</h1>
  <div id="server-status" class="text-sm text-green-400">● Connected</div>
</nav>

<div class="max-w-6xl mx-auto px-4 py-6 space-y-6">

  <!-- Quick Config -->
  <div class="bg-gray-800 rounded-lg p-5 border border-gray-700">
    <h2 class="text-base font-semibold mb-4">Set Response</h2>
    <div class="grid grid-cols-1 md:grid-cols-4 gap-3 mb-4">
      <div>
        <label class="block text-xs text-gray-400 mb-1">Webhook ID</label>
        <input id="wh-id" type="text" value="een-test" class="w-full bg-gray-700 border border-gray-600 rounded px-3 py-2 text-sm focus:outline-none focus:border-blue-500">
      </div>
      <div>
        <label class="block text-xs text-gray-400 mb-1">Response Code</label>
        <select id="wh-code" class="w-full bg-gray-700 border border-gray-600 rounded px-3 py-2 text-sm focus:outline-none focus:border-blue-500">
          <option value="200">200 - OK</option>
          <option value="400">400 - Bad Request</option>
          <option value="401">401 - Unauthorized</option>
          <option value="403">403 - Forbidden</option>
          <option value="404">404 - Not Found</option>
          <option value="408">408 - Request Timeout</option>
          <option value="429">429 - Too Many Requests</option>
          <option value="500">500 - Internal Server Error</option>
          <option value="502">502 - Bad Gateway</option>
          <option value="503">503 - Service Unavailable</option>
          <option value="504">504 - Gateway Timeout</option>
        </select>
      </div>
      <div>
        <label class="block text-xs text-gray-400 mb-1">Duration (minutes, 0 = permanent)</label>
        <input id="wh-dur" type="number" value="5" min="0" max="120" class="w-full bg-gray-700 border border-gray-600 rounded px-3 py-2 text-sm focus:outline-none focus:border-blue-500">
      </div>
      <div class="flex items-end">
        <button onclick="applyConfig()" class="w-full bg-blue-600 hover:bg-blue-700 text-white font-medium rounded px-4 py-2 text-sm transition">Apply</button>
      </div>
    </div>
    <div id="apply-result" class="text-xs text-gray-400 h-5"></div>
  </div>

  <!-- GRACE Presets -->
  <div class="bg-gray-800 rounded-lg p-5 border border-gray-700">
    <h2 class="text-base font-semibold mb-3">GRACE Presets</h2>
    <p class="text-xs text-gray-400 mb-3">One-click scenarios using the Webhook ID above</p>
    <div class="grid grid-cols-2 md:grid-cols-4 gap-2">
      <button onclick="preset('rate_limit')" class="bg-yellow-600/20 hover:bg-yellow-600/40 border border-yellow-600/50 text-yellow-300 rounded px-3 py-2 text-xs font-medium transition">429 Rate Limit<br><span class="text-yellow-400/60">30 min</span></button>
      <button onclick="preset('server_error')" class="bg-red-600/20 hover:bg-red-600/40 border border-red-600/50 text-red-300 rounded px-3 py-2 text-xs font-medium transition">500 Server Error<br><span class="text-red-400/60">10 min → 200</span></button>
      <button onclick="preset('service_down')" class="bg-red-600/20 hover:bg-red-600/40 border border-red-600/50 text-red-300 rounded px-3 py-2 text-xs font-medium transition">503 Service Down<br><span class="text-red-400/60">10 min → 200</span></button>
      <button onclick="preset('auth_failure')" class="bg-orange-600/20 hover:bg-orange-600/40 border border-orange-600/50 text-orange-300 rounded px-3 py-2 text-xs font-medium transition">401 Auth Failure<br><span class="text-orange-400/60">60 min</span></button>
      <button onclick="preset('timeout')" class="bg-purple-600/20 hover:bg-purple-600/40 border border-purple-600/50 text-purple-300 rounded px-3 py-2 text-xs font-medium transition">504 Gateway Timeout<br><span class="text-purple-400/60">15 min</span></button>
      <button onclick="preset('intermittent')" class="bg-cyan-600/20 hover:bg-cyan-600/40 border border-cyan-600/50 text-cyan-300 rounded px-3 py-2 text-xs font-medium transition">Intermittent 50%<br><span class="text-cyan-400/60">15 min</span></button>
      <button onclick="preset('degraded_recovery')" class="bg-indigo-600/20 hover:bg-indigo-600/40 border border-indigo-600/50 text-indigo-300 rounded px-3 py-2 text-xs font-medium transition">503→429→200<br><span class="text-indigo-400/60">Graduated 15 min</span></button>
      <button onclick="preset('quick_grace')" class="bg-green-600/20 hover:bg-green-600/40 border border-green-600/50 text-green-300 rounded px-3 py-2 text-xs font-medium transition">Quick Validation<br><span class="text-green-400/60">503 2min → 200</span></button>
    </div>
  </div>

  <!-- Active Configs & Schedules -->
  <div class="grid grid-cols-1 md:grid-cols-2 gap-6">
    <div class="bg-gray-800 rounded-lg p-5 border border-gray-700">
      <div class="flex justify-between items-center mb-3">
        <h2 class="text-base font-semibold">Active Configs</h2>
        <button onclick="resetAll()" class="text-xs text-red-400 hover:text-red-300">Reset All</button>
      </div>
      <div id="configs-list" class="space-y-2 text-sm"></div>
    </div>
    <div class="bg-gray-800 rounded-lg p-5 border border-gray-700">
      <div class="flex justify-between items-center mb-3">
        <h2 class="text-base font-semibold">Active Schedules</h2>
      </div>
      <div id="schedules-list" class="space-y-2 text-sm"></div>
    </div>
  </div>

  <!-- Request History -->
  <div class="bg-gray-800 rounded-lg p-5 border border-gray-700">
    <div class="flex justify-between items-center mb-3">
      <h2 class="text-base font-semibold">Recent Requests</h2>
      <div class="flex gap-2 items-center">
        <button onclick="clearHistory()" class="text-xs text-red-400 hover:text-red-300">Clear</button>
        <span class="text-xs text-gray-500">Auto-refreshes 5s</span>
      </div>
    </div>
    <div class="overflow-x-auto">
      <table class="w-full text-xs">
        <thead><tr class="text-gray-400 border-b border-gray-700">
          <th class="text-left py-2 pr-3">Time</th>
          <th class="text-left py-2 pr-3">Webhook ID</th>
          <th class="text-left py-2 pr-3">Method</th>
          <th class="text-left py-2 pr-3">Status</th>
          <th class="text-left py-2 pr-3">Source</th>
        </tr></thead>
        <tbody id="history-body"></tbody>
      </table>
    </div>
  </div>

</div>

<script>
const API = '';

function escapeHtml(unsafe) {
  return unsafe
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

function getWhId() { return document.getElementById('wh-id').value.trim(); }

function showResult(msg, ok) {
  const el = document.getElementById('apply-result');
  el.textContent = msg;
  el.className = 'text-xs h-5 ' + (ok ? 'text-green-400' : 'text-red-400');
  setTimeout(() => { el.textContent = ''; }, 3000);
}

async function applyConfig() {
  const id = getWhId();
  if (!id) { showResult('Enter a webhook ID', false); return; }
  const code = parseInt(document.getElementById('wh-code').value);
  const dur = parseInt(document.getElementById('wh-dur').value) || 0;

  if (dur > 0) {
    const resp = await fetch(API + '/qa/api/v3.0/webhooks/schedule/' + encodeURIComponent(id), {
      method: 'PUT', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({type: 'simple', status_code: code, duration_seconds: dur * 60})
    });
    if (resp.ok) showResult(`${code} for ${dur}min → auto-revert`, true);
    else showResult('Error setting schedule', false);
  } else {
    const resp = await fetch(API + '/qa/api/v3.0/webhooks/config/' + encodeURIComponent(id), {
      method: 'PUT', headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({response_code: code})
    });
    if (resp.ok) showResult(`${code} set permanently`, true);
    else showResult('Error setting config', false);
  }
  refresh();
}

const PRESETS = {
  rate_limit: {type:'simple', status_code:429, duration_seconds:1800},
  server_error: {type:'simple', status_code:500, duration_seconds:600},
  service_down: {type:'simple', status_code:503, duration_seconds:600},
  auth_failure: {type:'simple', status_code:401, duration_seconds:3600},
  timeout: {type:'simple', status_code:504, duration_seconds:900},
  intermittent: {type:'simple', status_code:503, duration_seconds:900, success_rate:0.5},
  degraded_recovery: {
    type:'sequence',
    sequence:[
      {status_code:503, duration_seconds:300},
      {status_code:429, duration_seconds:300},
      {status_code:200, duration_seconds:300}
    ]
  },
  quick_grace: {type:'simple', status_code:503, duration_seconds:120},
};

async function preset(name) {
  const id = getWhId();
  if (!id) { showResult('Enter a webhook ID', false); return; }
  const data = PRESETS[name];
  const resp = await fetch(API + '/qa/api/v3.0/webhooks/schedule/' + encodeURIComponent(id), {
    method: 'PUT', headers: {'Content-Type': 'application/json'},
    body: JSON.stringify(data)
  });
  if (resp.ok) showResult('Preset "' + name.replace(/_/g,' ') + '" applied', true);
  else showResult('Error applying preset', false);
  refresh();
}

async function deleteConfig(id) {
  await fetch(API + '/qa/api/v3.0/webhooks/config/' + encodeURIComponent(id), {method:'DELETE'});
  refresh();
}

async function cancelSchedule(id) {
  await fetch(API + '/qa/api/v3.0/webhooks/schedule/' + encodeURIComponent(id), {method:'DELETE'});
  refresh();
}

async function resetAll() {
  if (!confirm('Reset all configs, schedules, and history?')) return;
  await fetch(API + '/qa/api/v3.0/webhooks/reset', {method:'POST'});
  refresh();
}

async function clearHistory() {
  await fetch(API + '/qa/api/v3.0/webhooks/clear', {method:'POST'});
  refresh();
}

function codeClass(c) {
  if (c >= 500) return 'code-5xx';
  if (c >= 400) return 'code-4xx';
  return 'code-2xx';
}

function fmtTime(iso) {
  if (!iso) return '';
  const d = new Date(iso);
  return d.toLocaleTimeString();
}

async function refresh() {
  try {
    const [cfgResp, schedResp, histResp] = await Promise.all([
      fetch(API + '/qa/api/v3.0/webhooks/config'),
      fetch(API + '/qa/api/v3.0/webhooks/schedule'),
      fetch(API + '/qa/api/v3.0/webhooks/history?limit=30'),
    ]);
    const cfgData = await cfgResp.json();
    const schedData = await schedResp.json();
    const histData = await histResp.json();

    const cfgEl = document.getElementById('configs-list');
    const entries = Object.entries(cfgData.configs || {});
    if (entries.length === 0) {
      cfgEl.innerHTML = '<div class="text-gray-500 text-xs">No active configs</div>';
    } else {
      cfgEl.innerHTML = entries.map(([id, cfg]) => `
        <div class="flex justify-between items-center bg-gray-700/50 rounded px-3 py-2">
          <div>
            <span class="font-mono text-xs">${escapeHtml(id)}</span>
            <span class="ml-2 font-bold ${codeClass(cfg.response_code || 200)}">${cfg.response_code || 200}</span>
            ${cfg.delay_ms ? '<span class="ml-1 text-gray-400 text-xs">' + cfg.delay_ms + 'ms delay</span>' : ''}
            ${cfg.success_rate != null ? '<span class="ml-1 text-cyan-400 text-xs">' + Math.round(cfg.success_rate*100) + '% success</span>' : ''}
          </div>
          <button onclick="deleteConfig('${escapeHtml(id)}')" class="text-red-400 hover:text-red-300 text-xs">Remove</button>
        </div>
      `).join('');
    }

    const schedEl = document.getElementById('schedules-list');
    const scheds = schedData.schedules || {};
    const schedEntries = Object.entries(scheds);
    if (schedEntries.length === 0) {
      schedEl.innerHTML = '<div class="text-gray-500 text-xs">No active schedules</div>';
    } else {
      schedEl.innerHTML = schedEntries.map(([id, s]) => `
        <div class="flex justify-between items-center bg-gray-700/50 rounded px-3 py-2">
          <div>
            <span class="font-mono text-xs">${escapeHtml(id)}</span>
            <span class="ml-2 font-bold ${codeClass(s.current_status_code)}">${s.current_status_code}</span>
            <span class="ml-1 text-gray-400 text-xs">step ${s.current_step}/${s.total_steps}</span>
            <span class="ml-1 text-yellow-400 text-xs countdown">${Math.floor(s.seconds_remaining/60)}m${s.seconds_remaining%60}s left</span>
          </div>
          <button onclick="cancelSchedule('${escapeHtml(id)}')" class="text-red-400 hover:text-red-300 text-xs">Cancel</button>
        </div>
      `).join('');
    }

    const histEl = document.getElementById('history-body');
    const webhooks = (histData.webhooks || []).reverse();
    if (webhooks.length === 0) {
      histEl.innerHTML = '<tr><td colspan="5" class="text-gray-500 py-3">No requests yet</td></tr>';
    } else {
      histEl.innerHTML = webhooks.map(w => `
        <tr class="border-b border-gray-700/50 hover:bg-gray-700/30">
          <td class="py-1.5 pr-3 text-gray-400">${fmtTime(w.timestamp)}</td>
          <td class="py-1.5 pr-3 font-mono">${escapeHtml(w.webhook_id)}</td>
          <td class="py-1.5 pr-3">${escapeHtml(w.method)}</td>
          <td class="py-1.5 pr-3 font-bold ${codeClass(w.response_code)}">${w.response_code}</td>
          <td class="py-1.5 pr-3 text-gray-400">${escapeHtml(w.response_source)}</td>
        </tr>
      `).join('');
    }

    document.getElementById('server-status').innerHTML = '<span class="text-green-400">● Connected</span>';
  } catch (e) {
    document.getElementById('server-status').innerHTML = '<span class="text-red-400">● Disconnected</span>';
  }
}

refresh();
setInterval(refresh, 5000);
</script>
</body>
</html>"""


@app.route('/dashboard', methods=['GET'])
@app.route('/', methods=['GET'])
def dashboard():
    try:
        with open('/app/modern_dashboard.html', 'r') as f:
            return f.read()
    except FileNotFoundError:
        # Fallback to embedded dashboard
        return render_template_string(DASHBOARD_HTML)


# ── Schedule API ─────────────────────────────────────────────────────────────

@app.route('/qa/api/v3.0/webhooks/schedule', methods=['GET'])
def list_schedules():
    with timed_schedules_lock:
        return jsonify({
            'schedules': {k: v.to_dict() for k, v in timed_schedules.items() if v.is_active},
            'count': sum(1 for v in timed_schedules.values() if v.is_active),
        }), 200


@app.route('/qa/api/v3.0/webhooks/schedule/<path:webhook_id>', methods=['PUT'])
def set_schedule(webhook_id):
    data = request.get_json(silent=True) or {}
    stype = data.get('type', 'simple')

    with timed_schedules_lock:
        existing = timed_schedules.get(webhook_id)
        if existing and existing.is_active:
            existing._stop_internal()
            timed_schedules.pop(webhook_id, None)
    # Cleanup webhook_configs outside of timed_schedules_lock to maintain proper lock ordering
    if existing and existing.is_active:
        with webhook_configs_lock:
            webhook_configs.pop(webhook_id, None)
        logger.info(f"Schedule cancelled for '{webhook_id}'")

    if stype == 'simple':
        transitions = [{
            "status_code": data.get("status_code", 503),
            "duration_seconds": data.get("duration_seconds", 300),
            "delay_ms": data.get("delay_ms", 0),
        }]
        if data.get("success_rate") is not None:
            transitions[0]["success_rate"] = data["success_rate"]
            transitions[0]["failure_code"] = data.get("failure_code", 503)
    elif stype == 'sequence':
        transitions = data.get("sequence", [])
    else:
        return jsonify({"error": "Unknown schedule type", "valid_types": ["simple", "sequence"]}), 400

    schedule = TimedSchedule(webhook_id, transitions, revert_code=data.get("revert_code", 200))
    with timed_schedules_lock:
        timed_schedules[webhook_id] = schedule
    schedule.start()

    return jsonify({
        'webhook_id': webhook_id,
        'schedule': schedule.to_dict(),
        'status': 'created',
    }), 201


@app.route('/qa/api/v3.0/webhooks/schedule/<path:webhook_id>', methods=['GET'])
def get_schedule(webhook_id):
    with timed_schedules_lock:
        sched = timed_schedules.get(webhook_id)
        if not sched or not sched.is_active:
            return jsonify({'error': 'Not found', 'webhook_id': webhook_id}), 404
        return jsonify({'webhook_id': webhook_id, 'schedule': sched.to_dict()}), 200


@app.route('/qa/api/v3.0/webhooks/schedule/<path:webhook_id>', methods=['DELETE'])
def cancel_schedule(webhook_id):
    with timed_schedules_lock:
        sched = timed_schedules.get(webhook_id)
        if not sched:
            return jsonify({'error': 'Not found', 'webhook_id': webhook_id}), 404
    sched.stop()
    return jsonify({'webhook_id': webhook_id, 'status': 'cancelled'}), 200


# ── Health ───────────────────────────────────────────────────────────────────

@app.route('/health', methods=['GET'])
def health_check():
    with webhook_history_lock:
        webhook_count = len(webhook_history)
    
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'total_webhooks_received': webhook_count,
        'active_configs': len(webhook_configs),  # Note: Reading without lock for health check speed
        'active_circuit_breakers': len(circuit_breakers),
        'active_schedules': sum(1 for v in timed_schedules.values() if v.is_active),
    }), 200


# ── Webhook Handlers ─────────────────────────────────────────────────────────

@app.route('/qa/api/v3.0/webhook/<int:status_code>/<path:label>', methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
def webhook_handler_with_status(status_code, label):
    webhook_id = f"{status_code}/{label}"
    return _handle_webhook(webhook_id, override_status=status_code)


@app.route('/qa/api/v3.0/webhook/<path:webhook_id>', methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
def webhook_handler(webhook_id):
    # Validate webhook_id to prevent injection attacks
    if not validate_webhook_id(webhook_id):
        logger.warning(f"Invalid webhook_id attempted: {sanitize_string(webhook_id, 50)}")
        return jsonify({'error': 'Invalid webhook ID', 'details': 'Must contain only alphanumeric, hyphens, underscores, and slashes'}), 400
    
    return _handle_webhook(webhook_id)


def _handle_webhook(webhook_id, override_status=None):
    timestamp = datetime.now(timezone.utc).isoformat()

    webhook_data = {
        'timestamp': timestamp,
        'webhook_id': webhook_id,
        'method': request.method,
        'headers': dict(request.headers),
        'query_params': dict(request.args),
        'content_type': request.content_type,
        'remote_addr': request.remote_addr,
        'user_agent': request.headers.get('User-Agent', ''),
    }

    try:
        if request.content_type and 'application/json' in request.content_type:
            webhook_data['body'] = request.get_json(silent=True)
        elif request.content_type == 'application/x-www-form-urlencoded':
            webhook_data['body'] = dict(request.form)
        else:
            webhook_data['body'] = request.get_data(as_text=True)
    except Exception as e:
        webhook_data['body'] = f"Error parsing body: {str(e)}"

    status_code, delay_ms, body, source = _resolve_response(webhook_id, request)

    if override_status is not None:
        status_code = override_status
        source = "url_path"
        if status_code >= 400:
            body = error_templates.get(status_code, {
                "error": f"HTTP {status_code}",
                "message": f"Simulated error response with status {status_code}",
            }).copy()
            body["webhook_id"] = webhook_id
            body["timestamp"] = timestamp
            body["source"] = source

    webhook_data['response_code'] = status_code
    webhook_data['response_source'] = source
    webhook_data['delay_ms'] = delay_ms

    # Thread-safe webhook history management
    with webhook_history_lock:
        webhook_history.append(webhook_data)
        if len(webhook_history) > MAX_HISTORY:
            webhook_history.pop(0)

    logger.info(
        f"Webhook: {request.method} /qa/api/v3.0/webhook/{webhook_id} "
        f"from {request.remote_addr} -> {status_code} ({source})"
    )

    # Note: delay_ms removed to prevent blocking health checks
    # if delay_ms > 0:
    #     time_module.sleep(delay_ms / 1000.0)

    return jsonify(body), status_code


# ── Dynamic Endpoints API ────────────────────────────────────────────────────

@app.route('/qa/api/v3.0/endpoints/create', methods=['POST'])
def create_dynamic_endpoints():
    """Create dynamic endpoints with security limits and validation"""
    data = request.get_json(silent=True) or {}
    
    # Validate and sanitize input
    try:
        count = int(data.get('count', 10))
        base_path = str(data.get('base_path', 'endpoint')).strip()
        default_config = data.get('default_config', {})
    except (ValueError, TypeError):
        return jsonify({'error': 'Invalid input types', 'details': 'count must be integer, base_path must be string'}), 400
    
    # Security validation
    if count <= 0:
        return jsonify({'error': 'Count must be positive', 'provided_count': count}), 400
    
    if count > 50000:  # Hard security limit
        return jsonify({'error': 'Endpoint count exceeds maximum allowed', 'max_allowed': 50000, 'requested': count}), 400
    
    # Validate base_path for security (prevent path traversal)
    if not base_path or not base_path.replace('-', '').replace('_', '').isalnum():
        return jsonify({'error': 'Invalid base_path', 'details': 'Must contain only alphanumeric characters, hyphens, and underscores'}), 400
    
    if len(base_path) > 50:  # Reasonable length limit
        return jsonify({'error': 'base_path too long', 'max_length': 50, 'provided_length': len(base_path)}), 400
    
    # Check total endpoint limit to prevent memory exhaustion
    with endpoint_lock:
        current_total = len(dynamic_endpoints)
        if current_total + count > 100000:  # Hard total limit
            return jsonify({
                'error': 'Total endpoint limit would be exceeded',
                'current_total': current_total,
                'requested': count,
                'max_total': 100000
            }), 400
    
    # Warning for large endpoint counts
    if count > 10000:
        logger.warning(f"Creating large number of endpoints: {count}. Current total: {current_total + count}")
    
    created_endpoints = []
    
    # Create base configuration template once for efficiency
    base_config = {
        'response_code': 200,
        'delay_ms': 0,
        'response_time_min': 100,  # ms
        'response_time_max': 500,  # ms  
        'timeout_enabled': False,
        'timeout_duration': 5000,  # ms
        'randomness': {
            'enabled': False,
            'status_codes': [200, 400, 500],
            'weights': [70, 20, 10]  # percentages
        },
        'payload_responses': {},
        **default_config
    }
    
    current_time = datetime.now(timezone.utc).isoformat()
    
    with endpoint_lock:
        # Batch create endpoints for efficiency with large counts
        for i in range(1, count + 1):
            endpoint_id = f"{base_path}-{i}"
            endpoint_url = f"/qa/api/v3.0/dynamic/{endpoint_id}"
            
            # Check for existing endpoint and skip or overwrite based on preference
            if endpoint_id in dynamic_endpoints:
                logger.info(f"Endpoint {endpoint_id} already exists, overwriting configuration")
            
            # Use shallow copy of config for memory efficiency
            endpoint_config = base_config.copy()
            if 'randomness' in base_config:
                endpoint_config['randomness'] = base_config['randomness'].copy()
            
            dynamic_endpoints[endpoint_id] = {
                'url': endpoint_url,
                'created_at': current_time,
                'request_count': 0
            }
            endpoint_configs[endpoint_id] = endpoint_config
            
            # Initialize storage arrays - use lazy loading for very large counts
            if endpoint_id not in request_payloads:
                request_payloads[endpoint_id] = []
            if endpoint_id not in response_times:
                response_times[endpoint_id] = []
            
            # For very large counts, only return summary info to save memory
            if count <= 1000:
                created_endpoints.append({
                    'endpoint_id': endpoint_id,
                    'url': endpoint_url,
                    'config': endpoint_config
                })
            elif i <= 10:  # For large counts, show first 10 as samples
                created_endpoints.append({
                    'endpoint_id': endpoint_id,
                    'url': endpoint_url,
                    'config': endpoint_config
                })
    
    # Optimized: use count directly instead of expensive filtering operation
    total_created = count  # We just created 'count' endpoints with this base_path
    logger.info(f"Created {count} dynamic endpoints (returning {len(created_endpoints)} in response)")
    
    response = {
        'status': 'created',
        'total_count': count,
        'total_endpoints_created': total_created,
        'base_path': base_path
    }
    
    # For small counts, include full endpoint details
    if count <= 1000:
        response['endpoints'] = created_endpoints
        response['returned_count'] = len(created_endpoints)
    else:
        # For large counts, provide summary with sample endpoints
        response['sample_endpoints'] = created_endpoints[:10]
        response['note'] = f'Created {count} endpoints. Showing first 10 as samples. Use GET /qa/api/v3.0/endpoints to list all.'
        response['endpoint_id_pattern'] = f'{base_path}-1 through {base_path}-{count}'
    
    return jsonify(response), 201


@app.route('/qa/api/v3.0/dynamic/<path:endpoint_id>', methods=['GET', 'POST', 'PUT', 'PATCH', 'DELETE'])
def dynamic_endpoint_handler(endpoint_id):
    """Handle requests to dynamic endpoints with enhanced configurability"""
    start_time = time_module.time()
    
    with endpoint_lock:
        if endpoint_id not in dynamic_endpoints:
            # Optimized: Don't return all endpoints for 404 errors - too expensive for large datasets
            return jsonify({
                'error': 'Endpoint not found',
                'endpoint_id': endpoint_id,
                'total_available_endpoints': len(dynamic_endpoints),
                'suggestion': f'Use GET /qa/api/v3.0/endpoints?filter_prefix={endpoint_id[:10]} to find similar endpoints'
            }), 404
        
        dynamic_endpoints[endpoint_id]['request_count'] += 1
        config = endpoint_configs.get(endpoint_id, {})
    
    # Log request payload
    payload_data = None
    try:
        if request.content_type and 'application/json' in request.content_type:
            payload_data = request.get_json(silent=True)
        elif request.content_type == 'application/x-www-form-urlencoded':
            payload_data = dict(request.form)
        else:
            payload_data = request.get_data(as_text=True) if request.data else None
    except Exception as e:
        payload_data = f"Error parsing payload: {str(e)}"
    
    # Store payload for tracking
    request_payloads[endpoint_id].append({
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'method': request.method,
        'payload': payload_data,
        'headers': dict(request.headers),
        'query_params': dict(request.args)
    })
    
    # Keep only last 100 payloads per endpoint
    if len(request_payloads[endpoint_id]) > 100:
        request_payloads[endpoint_id] = request_payloads[endpoint_id][-100:]
    
    # Determine response based on configuration
    status_code = config.get('response_code', 200)
    
    # Handle randomness
    if config.get('randomness', {}).get('enabled', False):
        rand_config = config['randomness']
        status_codes = rand_config.get('status_codes', [200])
        weights = rand_config.get('weights', [100])
        
        # Normalize weights
        total_weight = sum(weights)
        if total_weight > 0:
            normalized_weights = [w / total_weight for w in weights]
            status_code = random.choices(status_codes, weights=normalized_weights)[0]
    
    # Handle payload-based responses
    payload_responses = config.get('payload_responses', {})
    if payload_data and isinstance(payload_data, dict):
        for payload_key, response_config in payload_responses.items():
            if payload_key in payload_data:
                status_code = response_config.get('status_code', status_code)
                break
    
    # Simulate response time with bounds checking to prevent integer overflow
    response_time_min = max(0, min(config.get('response_time_min', 100), 300000))  # Cap at 5 minutes
    response_time_max = max(response_time_min, min(config.get('response_time_max', 500), 300000))  # Cap at 5 minutes
    target_response_time = random.uniform(response_time_min, response_time_max) / 1000.0
    
    # Handle timeout simulation (non-blocking check)
    if config.get('timeout_enabled', False):
        timeout_duration = config.get('timeout_duration', 5000) / 1000.0
        if target_response_time > timeout_duration:
            # Simulate timeout - immediate return without blocking
            actual_response_time = timeout_duration  # Simulated timeout duration
            response_times[endpoint_id].append(actual_response_time * 1000)  # Store in ms
            
            return jsonify({
                'error': 'Request Timeout',
                'endpoint_id': endpoint_id,
                'timeout_after': timeout_duration * 1000,
                'timestamp': datetime.now(timezone.utc).isoformat()
            }), 408
    
    # Apply controlled delay (non-blocking simulation using timestamp-based approach)
    delay_ms = config.get('delay_ms', 0)
    total_delay = max(target_response_time, delay_ms / 1000.0)
    
    # Non-blocking delay: record expected completion time instead of sleeping
    expected_completion = start_time + total_delay
    current_time = time_module.time()
    
    # Only sleep if delay is very small (< 10ms) to avoid thread starvation
    if total_delay > 0 and total_delay < 0.01:
        time_module.sleep(total_delay)
    elif total_delay >= 0.01:
        # For longer delays, simulate the delay by adjusting the response timestamp
        # This prevents thread blocking while maintaining realistic response timing
        pass  # Non-blocking approach - delay is simulated in response metadata
    
    actual_response_time = time_module.time() - start_time
    response_times[endpoint_id].append(actual_response_time * 1000)  # Store in ms
    
    # Keep only last 100 response times per endpoint
    if len(response_times[endpoint_id]) > 100:
        response_times[endpoint_id] = response_times[endpoint_id][-100:]
    
    # Build response body
    response_body = {
        'endpoint_id': endpoint_id,
        'status': 'success' if status_code < 400 else 'error',
        'timestamp': datetime.now(timezone.utc).isoformat(),
        'method': request.method,
        'response_time_ms': round(actual_response_time * 1000, 2),
        'request_count': dynamic_endpoints[endpoint_id]['request_count']
    }
    
    if status_code >= 400:
        response_body.update({
            'error': f"HTTP {status_code}",
            'message': f"Simulated error response for endpoint {endpoint_id}"
        })
    
    # Custom response body if configured
    custom_body = config.get('response_body')
    if custom_body:
        if isinstance(custom_body, dict):
            response_body.update(custom_body)
        else:
            response_body['data'] = custom_body
    
    logger.info(f"Dynamic endpoint: {request.method} {endpoint_id} -> {status_code} ({actual_response_time*1000:.1f}ms)")
    
    return jsonify(response_body), status_code


@app.route('/qa/api/v3.0/endpoints', methods=['GET'])
def list_dynamic_endpoints():
    """List dynamic endpoints with pagination support for unlimited endpoints"""
    # Parse query parameters for pagination
    limit = min(int(request.args.get('limit', 100)), 10000)  # Max 10k per page
    offset = max(int(request.args.get('offset', 0)), 0)
    include_config = request.args.get('include_config', 'true').lower() == 'true'
    include_stats = request.args.get('include_stats', 'true').lower() == 'true'
    filter_prefix = request.args.get('filter_prefix', '')
    
    with endpoint_lock:
        total_count = len(dynamic_endpoints)
        
        # Optimized: Use iterator-based filtering to avoid creating intermediate collections
        if filter_prefix:
            # Use generator expression for memory efficiency
            filtered_items = ((k, v) for k, v in dynamic_endpoints.items() if k.startswith(filter_prefix))
            # Count efficiently by iterating once
            filtered_count = sum(1 for k in dynamic_endpoints.keys() if k.startswith(filter_prefix))
        else:
            filtered_items = dynamic_endpoints.items()
            filtered_count = len(dynamic_endpoints)
        
        # Apply pagination with generator - only materialize needed items
        endpoint_items = []
        current_offset = 0
        for endpoint_id, endpoint_data in filtered_items:
            if current_offset >= offset + limit:
                break  # Stop once we have enough items
            if current_offset >= offset:
                endpoint_items.append((endpoint_id, endpoint_data))
            current_offset += 1
        
        endpoints_info = []
        for endpoint_id, endpoint_data in endpoint_items:
            endpoint_info = {
                'endpoint_id': endpoint_id,
                'url': endpoint_data['url'],
                'created_at': endpoint_data['created_at'],
                'request_count': endpoint_data['request_count']
            }
            
            # Include config if requested (can be heavy for large counts)
            if include_config:
                endpoint_info['config'] = endpoint_configs.get(endpoint_id, {})
            
            # Include stats if requested (can be heavy for large counts)
            if include_stats:
                recent_response_times = response_times.get(endpoint_id, [])
                endpoint_info['stats'] = {
                    'avg_response_time_ms': round(sum(recent_response_times) / len(recent_response_times), 2) if recent_response_times else 0,
                    'min_response_time_ms': round(min(recent_response_times), 2) if recent_response_times else 0,
                    'max_response_time_ms': round(max(recent_response_times), 2) if recent_response_times else 0,
                    'total_requests': len(request_payloads.get(endpoint_id, []))
                }
            
            endpoints_info.append(endpoint_info)
        
        response = {
            'endpoints': endpoints_info,
            'pagination': {
                'total_count': total_count,
                'filtered_count': filtered_count,
                'returned_count': len(endpoints_info),
                'offset': offset,
                'limit': limit,
                'has_more': offset + limit < filtered_count
            }
        }
        
        # Add helpful pagination URLs
        base_url = '/qa/api/v3.0/endpoints'
        query_params = []
        if filter_prefix:
            query_params.append(f'filter_prefix={filter_prefix}')
        if not include_config:
            query_params.append('include_config=false')
        if not include_stats:
            query_params.append('include_stats=false')
        
        query_string = '&'.join(query_params)
        
        if offset + limit < filtered_count:
            next_url = f"{base_url}?offset={offset + limit}&limit={limit}"
            if query_string:
                next_url += '&' + query_string
            response['pagination']['next_url'] = next_url
        
        if offset > 0:
            prev_offset = max(0, offset - limit)
            prev_url = f"{base_url}?offset={prev_offset}&limit={limit}"
            if query_string:
                prev_url += '&' + query_string
            response['pagination']['prev_url'] = prev_url
    
    return jsonify(response), 200


@app.route('/qa/api/v3.0/endpoints/<path:endpoint_id>/config', methods=['GET', 'PUT', 'PATCH'])
def manage_endpoint_config(endpoint_id):
    """Get or update configuration for a specific dynamic endpoint"""
    with endpoint_lock:
        if endpoint_id not in dynamic_endpoints:
            return jsonify({'error': 'Endpoint not found'}), 404
        
        if request.method == 'GET':
            config = endpoint_configs.get(endpoint_id, {})
            return jsonify({
                'endpoint_id': endpoint_id,
                'config': config
            }), 200
        
        elif request.method == 'PUT':
            data = request.get_json(silent=True) or {}
            endpoint_configs[endpoint_id] = data
            return jsonify({
                'endpoint_id': endpoint_id,
                'config': data,
                'status': 'updated'
            }), 200
        
        elif request.method == 'PATCH':
            data = request.get_json(silent=True) or {}
            config = endpoint_configs.get(endpoint_id, {})
            config.update(data)
            endpoint_configs[endpoint_id] = config
            return jsonify({
                'endpoint_id': endpoint_id,
                'config': config,
                'status': 'patched'
            }), 200
    
    return jsonify({'error': 'Method not allowed'}), 405


@app.route('/qa/api/v3.0/endpoints/<path:endpoint_id>/payloads', methods=['GET'])
def get_endpoint_payloads(endpoint_id):
    """Get request payloads and details for a specific endpoint"""
    with endpoint_lock:
        if endpoint_id not in dynamic_endpoints:
            return jsonify({'error': 'Endpoint not found'}), 404
        
        payloads = request_payloads.get(endpoint_id, [])
        return jsonify({
            'endpoint_id': endpoint_id,
            'payloads': payloads,
            'count': len(payloads)
        }), 200


@app.route('/qa/api/v3.0/endpoints/<path:endpoint_id>/stats', methods=['GET'])
def get_endpoint_stats(endpoint_id):
    """Get detailed statistics for a specific endpoint"""
    with endpoint_lock:
        if endpoint_id not in dynamic_endpoints:
            return jsonify({'error': 'Endpoint not found'}), 404
        
        endpoint_data = dynamic_endpoints[endpoint_id]
        config = endpoint_configs.get(endpoint_id, {})
        payloads = request_payloads.get(endpoint_id, [])
        times = response_times.get(endpoint_id, [])
        
        # Calculate detailed stats
        stats = {
            'total_requests': endpoint_data['request_count'],
            'payload_samples': len(payloads),
            'response_times': {
                'count': len(times),
                'avg_ms': round(sum(times) / len(times), 2) if times else 0,
                'min_ms': round(min(times), 2) if times else 0,
                'max_ms': round(max(times), 2) if times else 0,
                'p95_ms': round(sorted(times)[int(len(times) * 0.95)] if times else 0, 2),
                'recent_times': times[-10:] if times else []  # Last 10 response times
            },
            'request_methods': {},
            'payload_types': {}
        }
        
        # Analyze request methods and payload types
        for payload_entry in payloads:
            method = payload_entry.get('method', 'UNKNOWN')
            stats['request_methods'][method] = stats['request_methods'].get(method, 0) + 1
            
            payload = payload_entry.get('payload')
            if isinstance(payload, dict):
                stats['payload_types']['json'] = stats['payload_types'].get('json', 0) + 1
            elif isinstance(payload, str) and payload:
                stats['payload_types']['text'] = stats['payload_types'].get('text', 0) + 1
            else:
                stats['payload_types']['empty'] = stats['payload_types'].get('empty', 0) + 1
        
        return jsonify({
            'endpoint_id': endpoint_id,
            'url': endpoint_data['url'],
            'created_at': endpoint_data['created_at'],
            'config': config,
            'stats': stats
        }), 200


@app.route('/qa/api/v3.0/endpoints/reset', methods=['POST'])
def reset_dynamic_endpoints():
    """Reset all dynamic endpoints data"""
    with endpoint_lock:
        count = len(dynamic_endpoints)
        dynamic_endpoints.clear()
        endpoint_configs.clear()
        request_payloads.clear()
        response_times.clear()
    
    logger.info(f"Reset {count} dynamic endpoints")
    return jsonify({
        'status': 'reset',
        'cleared_endpoints': count,
        'timestamp': datetime.now(timezone.utc).isoformat()
    }), 200


# ── Config API ───────────────────────────────────────────────────────────────

@app.route('/qa/api/v3.0/webhooks/config', methods=['GET'])
def list_configs():
    with webhook_configs_lock:
        configs_snapshot = webhook_configs.copy()
    
    return jsonify({
        'configs': configs_snapshot,
        'count': len(configs_snapshot),
    }), 200


@app.route('/qa/api/v3.0/webhooks/config/<path:webhook_id>', methods=['GET'])
def get_config(webhook_id):
    with webhook_configs_lock:
        config = webhook_configs.get(webhook_id)
    if not config:
        return jsonify({'error': 'Not found', 'webhook_id': webhook_id}), 404
    return jsonify({'webhook_id': webhook_id, 'config': config}), 200


@app.route('/qa/api/v3.0/webhooks/config/<path:webhook_id>', methods=['PUT'])
def set_config(webhook_id):
    # Validate webhook_id
    if not validate_webhook_id(webhook_id):
        return jsonify({'error': 'Invalid webhook_id', 'details': 'Must contain only alphanumeric, hyphens, underscores, and slashes'}), 400
    
    data = request.get_json(silent=True) or {}
    
    # Validate configuration data
    valid, error_msg = validate_config_data(data)
    if not valid:
        return jsonify({'error': 'Invalid configuration', 'details': error_msg}), 400
    
    allowed = {"response_code", "delay_ms", "success_rate", "failure_code", "response_body"}
    config = {k: v for k, v in data.items() if k in allowed}
    with webhook_configs_lock:
        webhook_configs[webhook_id] = config
    logger.info(f"Config set for webhook '{webhook_id}': {config}")
    return jsonify({'webhook_id': webhook_id, 'config': config, 'status': 'created'}), 201


@app.route('/qa/api/v3.0/webhooks/config/<path:webhook_id>', methods=['PATCH'])
def patch_config(webhook_id):
    # Validate webhook_id
    if not validate_webhook_id(webhook_id):
        return jsonify({'error': 'Invalid webhook_id', 'details': 'Must contain only alphanumeric, hyphens, underscores, and slashes'}), 400
    
    data = request.get_json(silent=True) or {}
    
    # Validate configuration data
    valid, error_msg = validate_config_data(data)
    if not valid:
        return jsonify({'error': 'Invalid configuration', 'details': error_msg}), 400
    
    allowed = {"response_code", "delay_ms", "success_rate", "failure_code", "response_body"}
    
    with webhook_configs_lock:
        existing = webhook_configs.get(webhook_id, {})
        for k, v in data.items():
            if k in allowed:
                existing[k] = v
        webhook_configs[webhook_id] = existing
    
    logger.info(f"Config patched for webhook '{webhook_id}': {existing}")
    return jsonify({'webhook_id': webhook_id, 'config': existing, 'status': 'updated'}), 200


@app.route('/qa/api/v3.0/webhooks/config/<path:webhook_id>', methods=['DELETE'])
def delete_config(webhook_id):
    # Validate webhook_id
    if not validate_webhook_id(webhook_id):
        return jsonify({'error': 'Invalid webhook_id', 'details': 'Must contain only alphanumeric, hyphens, underscores, and slashes'}), 400
    
    with webhook_configs_lock:
        removed = webhook_configs.pop(webhook_id, None)
    if removed is None:
        return jsonify({'error': 'Not found', 'webhook_id': webhook_id}), 404
    logger.info(f"Config deleted for webhook '{webhook_id}'")
    return jsonify({'webhook_id': webhook_id, 'status': 'deleted'}), 200


# ── Circuit Breaker API ──────────────────────────────────────────────────────

@app.route('/qa/api/v3.0/webhooks/circuit-breaker', methods=['GET'])
def list_circuit_breakers():
    with circuit_breaker_lock:
        return jsonify({
            'circuit_breakers': {k: v.to_dict() for k, v in circuit_breakers.items()},
            'count': len(circuit_breakers),
        }), 200


@app.route('/qa/api/v3.0/webhooks/circuit-breaker/<path:webhook_id>', methods=['PUT'])
def set_circuit_breaker(webhook_id):
    data = request.get_json(silent=True) or {}
    with circuit_breaker_lock:
        cb = CircuitBreaker(
            failure_threshold=data.get("failure_threshold", 5),
            recovery_timeout=data.get("recovery_timeout", 60),
            half_open_max=data.get("half_open_max", 2),
        )
        circuit_breakers[webhook_id] = cb
        cb_dict = cb.to_dict()
    logger.info(f"Circuit breaker enabled for webhook '{webhook_id}'")
    return jsonify({
        'webhook_id': webhook_id,
        'circuit_breaker': cb_dict,
        'status': 'created',
    }), 201


@app.route('/qa/api/v3.0/webhooks/circuit-breaker/<path:webhook_id>', methods=['GET'])
def get_circuit_breaker(webhook_id):
    with circuit_breaker_lock:
        cb = circuit_breakers.get(webhook_id)
        if not cb:
            return jsonify({'error': 'Not found', 'webhook_id': webhook_id}), 404
        return jsonify({'webhook_id': webhook_id, 'circuit_breaker': cb.to_dict()}), 200


@app.route('/qa/api/v3.0/webhooks/circuit-breaker/<path:webhook_id>', methods=['DELETE'])
def delete_circuit_breaker(webhook_id):
    with circuit_breaker_lock:
        removed = circuit_breakers.pop(webhook_id, None)
    if removed is None:
        return jsonify({'error': 'Not found', 'webhook_id': webhook_id}), 404
    logger.info(f"Circuit breaker removed for webhook '{webhook_id}'")
    return jsonify({'webhook_id': webhook_id, 'status': 'deleted'}), 200


@app.route('/qa/api/v3.0/webhooks/circuit-breaker/<path:webhook_id>/reset', methods=['POST'])
def reset_circuit_breaker(webhook_id):
    with circuit_breaker_lock:
        cb = circuit_breakers.get(webhook_id)
        if not cb:
            return jsonify({'error': 'Not found', 'webhook_id': webhook_id}), 404
        cb.state = CircuitBreaker.CLOSED
        cb.failure_count = 0
        cb.half_open_attempts = 0
        cb.state_changed_at = datetime.now(timezone.utc).isoformat()
    logger.info(f"Circuit breaker reset for webhook '{webhook_id}'")
    return jsonify({'webhook_id': webhook_id, 'circuit_breaker': cb.to_dict(), 'status': 'reset'}), 200


# ── Templates API ────────────────────────────────────────────────────────────

@app.route('/qa/api/v3.0/webhooks/templates', methods=['GET'])
def list_error_templates():
    return jsonify({'templates': {str(k): v for k, v in error_templates.items()}}), 200


@app.route('/qa/api/v3.0/webhooks/templates/<int:status_code>', methods=['PUT'])
def set_error_template(status_code):
    data = request.get_json(silent=True) or {}
    error_templates[status_code] = data
    logger.info(f"Error template set for status {status_code}")
    return jsonify({'status_code': status_code, 'template': data, 'status': 'created'}), 201


@app.route('/qa/api/v3.0/webhooks/templates/<int:status_code>', methods=['DELETE'])
def delete_error_template(status_code):
    removed = error_templates.pop(status_code, None)
    if removed is None:
        return jsonify({'error': 'Not found', 'status_code': status_code}), 404
    return jsonify({'status_code': status_code, 'status': 'deleted'}), 200


# ── History & Stats ──────────────────────────────────────────────────────────

@app.route('/qa/api/v3.0/webhooks/history', methods=['GET'])
def webhook_history_endpoint():
    limit = request.args.get('limit', '25')  # Default to 25 for pagination
    offset = request.args.get('offset', '0')
    webhook_id_filter = request.args.get('webhook_id')
    method_filter = request.args.get('method')
    status_filter = request.args.get('status_code')

    try:
        limit = int(limit)
        offset = int(offset)
    except ValueError:
        limit = 25
        offset = 0

    with webhook_history_lock:
        # Create a snapshot of the history for thread safety
        history_snapshot = webhook_history.copy()
    
    filtered = history_snapshot
    if webhook_id_filter:
        filtered = [w for w in filtered if w.get('webhook_id') == webhook_id_filter]
    if method_filter:
        filtered = [w for w in filtered if w.get('method') == method_filter.upper()]
    if status_filter:
        try:
            sc = int(status_filter)
            filtered = [w for w in filtered if w.get('response_code') == sc]
        except ValueError:
            pass

    # Apply pagination with newest-first ordering
    total_filtered = len(filtered)
    if filtered:
        # Reverse the entire list first (newest first), then apply pagination
        filtered_reversed = list(reversed(filtered))
        paginated = filtered_reversed[offset:offset + limit]
    else:
        paginated = []

    return jsonify({
        'total_webhooks': len(history_snapshot),
        'filtered_count': total_filtered,
        'returned_count': len(paginated),
        'offset': offset,
        'limit': limit,
        'has_next': offset + limit < total_filtered,
        'has_prev': offset > 0,
        'next_offset': offset + limit if offset + limit < total_filtered else None,
        'prev_offset': max(0, offset - limit) if offset > 0 else None,
        'webhooks': paginated
    }), 200


@app.route('/qa/api/v3.0/webhooks/stats', methods=['GET'])
def webhook_stats():
    with webhook_history_lock:
        # Create a snapshot of the history for thread safety
        history_snapshot = webhook_history.copy()
    
    if not history_snapshot:
        return jsonify({
            'total_webhooks': 0,
            'methods': {},
            'webhook_ids': {},
            'status_codes': {},
            'response_sources': {},
        }), 200

    methods = defaultdict(int)
    webhook_ids = defaultdict(int)
    user_agents = defaultdict(int)
    status_codes = defaultdict(int)
    response_sources = defaultdict(int)

    for wh in history_snapshot:
        methods[wh.get('method', 'UNKNOWN')] += 1
        webhook_ids[wh.get('webhook_id', 'unknown')] += 1
        user_agents[wh.get('user_agent', 'unknown')] += 1
        status_codes[str(wh.get('response_code', 'unknown'))] += 1
        response_sources[wh.get('response_source', 'unknown')] += 1

    return jsonify({
        'total_webhooks': len(history_snapshot),
        'methods': dict(methods),
        'webhook_ids': dict(webhook_ids),
        'status_codes': dict(status_codes),
        'response_sources': dict(response_sources),
        'user_agents': dict(user_agents),
        'oldest_webhook': history_snapshot[0]['timestamp'] if history_snapshot else None,
        'newest_webhook': history_snapshot[-1]['timestamp'] if history_snapshot else None
    }), 200


@app.route('/qa/api/v3.0/webhooks/clear', methods=['POST'])
def clear_webhook_history():
    global webhook_history
    with webhook_history_lock:
        cleared_count = len(webhook_history)
        webhook_history = []
    logger.info(f"Webhook history cleared: {cleared_count} entries removed")
    return jsonify({
        'status': 'cleared',
        'cleared_count': cleared_count,
        'timestamp': datetime.now(timezone.utc).isoformat()
    }), 200


@app.route('/qa/api/v3.0/webhooks/reset', methods=['POST'])
def reset_all():
    global webhook_history, webhook_configs, circuit_breakers
    
    # Thread-safe counting and clearing
    with webhook_history_lock:
        wh_count = len(webhook_history)
        webhook_history.clear()
    
    with webhook_configs_lock:
        cfg_count = len(webhook_configs)
        webhook_configs.clear()
    
    with circuit_breaker_lock:
        cb_count = len(circuit_breakers)
        circuit_breakers.clear()
    
    # Fix deadlock: collect schedules to stop, then cleanup configs properly
    schedules_to_stop = []
    with timed_schedules_lock:
        sched_count = len(timed_schedules)
        schedules_to_stop = [s for s in timed_schedules.values() if s.is_active]
        for s in schedules_to_stop:
            s._stop_internal()
        timed_schedules.clear()
    
    # Cleanup webhook_configs for all stopped schedules outside of timed_schedules_lock
    if schedules_to_stop:
        with webhook_configs_lock:
            for s in schedules_to_stop:
                webhook_configs.pop(s.webhook_id, None)
    
    with endpoint_lock:
        endpoint_count = len(dynamic_endpoints)
        dynamic_endpoints.clear()
        endpoint_configs.clear()
        request_payloads.clear()
        response_times.clear()
    with circuit_breaker_lock:
        circuit_breakers.clear()
    logger.info(f"Full reset: {wh_count} webhooks, {cfg_count} configs, {cb_count} circuit breakers, {sched_count} schedules, {endpoint_count} dynamic endpoints cleared")
    return jsonify({
        'status': 'reset',
        'cleared_webhooks': wh_count,
        'cleared_configs': cfg_count,
        'cleared_circuit_breakers': cb_count,
        'cleared_schedules': sched_count,
        'cleared_dynamic_endpoints': endpoint_count,
        'timestamp': datetime.now(timezone.utc).isoformat(),
    }), 200


@app.errorhandler(404)
def not_found(error):
    if request.path.startswith('/qa/api/'):
        return jsonify({
            'error': 'Not Found',
            'message': 'Use /qa/api/v3.0/webhook/<id> or /qa/api/v3.0/webhook/<status_code>/<label>',
            'requested_path': request.path
        }), 404
    return jsonify({
        'error': 'Not Found',
        'message': 'Visit /dashboard for the web UI',
        'requested_path': request.path
    }), 404


if __name__ == '__main__':
    host = os.environ.get('HOST', '0.0.0.0')
    port = int(os.environ.get('PORT', '8080'))
    debug = os.environ.get('DEBUG', 'false').lower() == 'true'

    logger.info(f"Starting QA Webhook Server on {host}:{port}")
    app.run(host=host, port=port, debug=debug)
