/**
 * MailGuard AI — background service worker (MV3).
 *
 * Coordinates scanning: receives scan results from the Gmail content
 * script, stores them (chrome.storage.local, max 50 scans), updates
 * the badge, and notifies on HIGH-risk mail. No email content is sent
 * anywhere — there is no backend in Milestone 1, so nothing leaves
 * the browser at all.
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
        chrome.notifications.create({
          type: 'basic',
          iconUrl: 'icons/icon128.png',
          title: 'MailGuard AI — High-risk email detected',
          message: `${scan.subject || 'Untitled email'} — score ${scan.score}/100. Do not open links or attachments.`,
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

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (!msg || !msg.type) return false;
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
