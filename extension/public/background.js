const MENU_SCAN_ID = "aegislens-scan-selection";

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus?.create({
    id: MENU_SCAN_ID,
    title: "Scan Selection with AegisLens (On-Device)",
    contexts: ["selection"],
  });
  chrome.sidePanel?.setPanelBehavior?.({ openPanelOnActionClick: true }).catch(() => {});
});

chrome.contextMenus?.onClicked.addListener(async (info, tab) => {
  if (info.menuItemId !== MENU_SCAN_ID) return;
  const text = (info.selectionText || "").trim();
  if (text) {
    await chrome.storage.local.set({
      aegisPendingText: text,
      aegisCapturedAt: Date.now(),
    });
  }
  if (tab?.id && chrome.sidePanel?.open) {
    await chrome.sidePanel.open({ tabId: tab.id }).catch(() => {});
  }
});
