/**
 * MailGuard AI — background service worker (MV3).
 *
 * Coordinates scanning: receives scan results from the Gmail content
 * script, stores them (chrome.storage.local, max 50 scans), updates
 * the badge, and notifies on HIGH-risk mail. No email content is sent
 * anywhere — the only network call is the optional, user-connected
 * Gmail API header read (gmail.metadata scope) to googleapis.com.
 *
 * Service workers can stop/restart, so all state lives in storage,
 * never in memory.
 */
'use strict';

const MAX_SCANS = 50;

function saveScan(scan, sendResponse) {
  chrome.storage.local.get({ scans: [], scannedCount: 0, flaggedCount: 0 }, (d) => {
    const scans = d.scans || [];
    scans.unshift(scan);
    const patch = {
      scans: scans.slice(0, MAX_SCANS),
      scannedCount: (d.scannedCount || 0) + 1,
      flaggedCount: (d.flaggedCount || 0) + (scan.level === 'SAFE' ? 0 : 1),
      lastScanAt: Date.now(),
    };
    chrome.storage.local.set(patch, () => {
      if (scan.level === 'HIGH') {
        chrome.action.setBadgeText({ text: '!' });
        chrome.action.setBadgeBackgroundColor({ color: '#C5221F' });
        // Use an absolute extension URL. A relative icon path can fail in
        // the MV3 service worker and surface as an uncaught notification error.
        const iconUrl = chrome.runtime.getURL('icons/icon128.png');
        chrome.notifications.create({
          type: 'basic',
          iconUrl,
          title: 'MailGuard AI — High-risk email detected',
          message: `${scan.subject || 'Untitled email'} — score ${scan.score}/100. Do not open links or attachments.`,
        }, () => {
          // Notification delivery is optional; never let an icon/platform
          // error break the scan or create an unhandled promise rejection.
          void chrome.runtime.lastError;
        });
      } else if (scan.level === 'SUSPICIOUS') {
        chrome.action.setBadgeText({ text: '?' });
        chrome.action.setBadgeBackgroundColor({ color: '#F9AB00' });
      }
      if (sendResponse) sendResponse({ ok: true });
    });
  });
  return true; // async response
}

// Gmail API (Milestone 2): read-only header metadata for one message.
// Scope gmail.metadata = headers + labels only, never bodies or attachments.
// Non-interactive from Gmail scans; the user connects once from Settings.
const HEADER_NAMES = ['Authentication-Results', 'Received-SPF', 'Return-Path', 'Reply-To', 'From', 'Received', 'Message-ID', 'Date'];

function getToken(interactive) {
  if (!chrome.identity) return Promise.resolve({ token: null, reason: 'identity-unavailable' });
  const manifest = chrome.runtime.getManifest();
  const clientId = manifest.oauth2 && manifest.oauth2.client_id;
  if (!clientId || clientId.includes('REPLACE_WITH_YOUR_CLIENT_ID')) {
    return Promise.resolve({ token: null, reason: 'client-not-configured' });
  }
  return new Promise((resolve) => {
    chrome.identity.getAuthToken({ interactive }, (value) => {
      const error = chrome.runtime.lastError;
      const token = value && (value.token || value);
      resolve(token
        ? { token, reason: null }
        : { token: null, reason: error && error.message ? error.message : 'not-connected' });
    });
  });
}

async function fetchHeaders(messageId) {
  if (!/^[0-9a-f]{8,64}$/i.test(messageId || '')) return { ok: false, reason: 'no-message-id' };
  const auth = await getToken(false);
  if (!auth.token) return { ok: false, reason: auth.reason };
  const qs = HEADER_NAMES.map((h) => 'metadataHeaders=' + encodeURIComponent(h)).join('&');
  const url = `https://gmail.googleapis.com/gmail/v1/users/me/messages/${messageId}?format=metadata&${qs}`;
  let token = auth.token;
  let res = await fetch(url, { headers: { Authorization: 'Bearer ' + token } });
  if (res.status === 401) { // stale token: drop it, retry once
    await new Promise((r) => chrome.identity.removeCachedAuthToken({ token }, r));
    const refreshed = await getToken(false);
    if (!refreshed.token) return { ok: false, reason: refreshed.reason };
    token = refreshed.token;
    res = await fetch(url, { headers: { Authorization: 'Bearer ' + token } });
  }
  if (!res.ok) return { ok: false, reason: 'api-' + res.status };
  const data = await res.json();
  return { ok: true, headers: (data.payload && data.payload.headers) || [] };
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || !msg.type) return false;
  if (msg.type === 'MAILGUARD_HEADERS') {
    fetchHeaders(msg.messageId).then(sendResponse, (e) => sendResponse({ ok: false, reason: String(e) }));
    return true;
  }
  if (msg.type === 'MAILGUARD_GMAIL_STATUS') {
    getToken(false).then((auth) => sendResponse({ ok: !!auth.token, reason: auth.reason }));
    return true;
  }
  if (msg.type === 'MAILGUARD_GMAIL_CONNECT') {
    getToken(true).then((auth) => sendResponse({ ok: !!auth.token, reason: auth.reason }));
    return true;
  }
  if (msg.type === 'MAILGUARD_GMAIL_DISCONNECT') {
    getToken(false).then((auth) => {
      if (!auth.token) return sendResponse({ ok: true });
      fetch('https://oauth2.googleapis.com/revoke?token=' + encodeURIComponent(auth.token), { method: 'POST' }).catch(() => {});
      chrome.identity.removeCachedAuthToken({ token: auth.token }, () => sendResponse({ ok: true }));
    });
    return true;
  }
  if (msg.type === 'MAILGUARD_SCAN') {
    return saveScan(msg.scan, sendResponse);
  }
  if (msg.type === 'MAILGUARD_OPEN_DASHBOARD') {
    chrome.tabs.create({ url: chrome.runtime.getURL('dashboard/dashboard.html') });
    return false;
  }
  if (msg.type === 'MAILGUARD_CLEAR_BADGE') {
    chrome.action.setBadgeText({ text: '' });
    return false;
  }
  return false;
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.get({ enabled: true }, (d) => {
    if (d.enabled === undefined) chrome.storage.local.set({ enabled: true });
  });
});
