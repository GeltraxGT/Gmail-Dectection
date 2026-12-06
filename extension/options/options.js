(function () {
  'use strict';
  var ids = ['enabled', 'notify', 'sampleData'];
  chrome.storage.local.get({ enabled: true, notify: true, sampleData: true }, function (d) {
    ids.forEach(function (id) { document.getElementById(id).checked = d[id] !== false; });
  });
  ids.forEach(function (id) {
    document.getElementById(id).addEventListener('change', function (e) {
      var patch = {}; patch[id] = e.target.checked;
      chrome.storage.local.set(patch, function () {
        document.getElementById('saved').textContent = 'Saved.';
      });
    });
  });
  document.getElementById('clear').addEventListener('click', function () {
    chrome.storage.local.set({ scans: [], scannedCount: 0, flaggedCount: 0 }, function () {
      document.getElementById('saved').textContent = 'Scan history cleared.';
    });
  });
  var gmailStatus = document.getElementById('gmailStatus');
  var oauthNote = document.getElementById('oauthNote');
  var setupNote = document.getElementById('setupNote');
  function setGmailStatus(message, state) {
    gmailStatus.textContent = message;
    gmailStatus.className = 'connection-status ' + state;
    if (state === 'connected') {
      oauthNote.classList.add('secondary');
      setupNote.hidden = true;
    } else {
      oauthNote.classList.remove('secondary');
      setupNote.hidden = false;
    }
  }
  function explainGmailResult(res, successText) {
    if (res && res.ok) {
      setGmailStatus(successText, 'connected');
      return;
    }
    var reason = res && res.reason;
    if (reason === 'client-not-configured') {
      setGmailStatus('OAuth is not configured. Add your Google OAuth client ID to extension/manifest.json, then reload the extension.', 'error');
    } else if (reason === 'not-connected' || reason === 'identity-unavailable') {
      setGmailStatus('Gmail is not connected. Choose Connect Gmail and approve the read-only headers permission.', 'disconnected');
    } else {
      setGmailStatus('Could not connect Gmail. Try Connect Gmail again or reload the extension.', 'error');
    }
  }
  function gmail(type, successText) {
    chrome.runtime.sendMessage({ type: type }, function (res) {
      if (chrome.runtime.lastError) {
        setGmailStatus('Extension error. Reload MailGuard AI and try again.', 'error');
        return;
      }
      explainGmailResult(res, successText);
    });
  }
  function refreshGmailStatus() {
    chrome.runtime.sendMessage({ type: 'MAILGUARD_GMAIL_STATUS' }, function (res) {
      if (chrome.runtime.lastError) {
        setGmailStatus('Could not check Gmail connection. Reload the extension and try again.', 'error');
        return;
      }
      if (res && res.ok) {
        setGmailStatus('Connected. Open an email in Gmail to read its authentication and routing headers.', 'connected');
      } else if (res && res.reason === 'client-not-configured') {
        explainGmailResult(res);
      } else {
        setGmailStatus('Not connected. Header checks remain UNVERIFIED until you connect Gmail.', 'disconnected');
      }
    });
  }
  document.getElementById('gmailConnect').addEventListener('click', function () {
    gmail('MAILGUARD_GMAIL_CONNECT', 'Connected. Open an email in Gmail to read its authentication and routing headers.');
  });
  document.getElementById('gmailDisconnect').addEventListener('click', function () {
    gmail('MAILGUARD_GMAIL_DISCONNECT', 'Disconnected. Header checks will show UNVERIFIED.');
  });
  refreshGmailStatus();
})();
