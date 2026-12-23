(() => {
  "use strict";

  const REFRESH_MS = 30000;
  const BANDWIDTH_POLL_MS = 3000; // 60s made the page look frozen; backend samples every 2s
  const SECURITY_POLL_MS = 15000;
  const WG_POLL_MS = 5000;
  const OV_POLL_MS = 5000;
  const SYSTEM_WINDOW = 600;

  const state = {
    lanInfo: { ip: "", cidr: "", net3: "" },   // router's LAN address (applyLanHints)
    leases: [],
    devices: [],          // device monitoring inventory (GET /api/devices), merged into the Clients table
    devAvail: false,
    flaggedOnly: false,
    lastOk: Date.now(),
    idleWarn: false,
    sortKey: "ip",
    sortDir: 1,
    filter: "",
    lastUpdate: null,
    timer: null,
    svcTab: "active",
    svcData: null,
    activeView: null,
    bwData: null,
    wgData: null,
    secCrowdsecUp: null,
    secBannedIps: new Set(),
    domains: [],
    domEditId: null,
    domEditSource: null,
    ovData: null,
    suricataSev: "HIGH",
    sysHostname: "",
    editingHost: false,
    cfgTarget: null,
    updTimer: null,
    logTimer: null,
    allThemes: [],
    activeTheme: "dark",
    authed: false,
    username: "",
    role: "viewer",
    isOwner: false,
    canManageUsers: false,
    users: [],
    themeBootstrapped: false,
    incidents: null,
    incidentTimer: null,
  };

  const els = {
    body: document.getElementById("leases-body"),
    count: document.getElementById("result-count"),
    devFlaggedOnly: document.getElementById("dev-flagged-only"),
    devFlaggedWrap: document.getElementById("dev-flagged-wrap"),
    search: document.getElementById("search"),
    total: document.getElementById("stat-total"),
    dynamic: document.getElementById("stat-dynamic"),
    reserved: document.getElementById("stat-reserved"),
    statStatic: document.getElementById("stat-static"),
    updated: document.getElementById("last-updated"),
    banner: document.getElementById("banner"),
    refresh: document.getElementById("refresh-btn"),
    auto: document.getElementById("auto-refresh"),
    empty: document.getElementById("empty-state"),
    soon: document.getElementById("soon-card"),
    title: document.getElementById("page-title"),
    dnsQueries: document.getElementById("dns-queries"),
    dnsHitrate: document.getElementById("dns-hitrate"),
    dnsMisses: document.getElementById("dns-misses"),
    dnsRecur: document.getElementById("dns-recur"),
    dnsTcp: document.getElementById("dns-tcp"),
    dnsUdp: document.getElementById("dns-udp"),
    dnsUnwanted: document.getElementById("dns-unwanted"),
    dnsUptime: document.getElementById("dns-uptime"),
    dnsVersion: document.getElementById("dns-version"),
    dnsQtypesBody: document.getElementById("dns-qtypes"),
    dnsRcodesBody: document.getElementById("dns-rcodes"),
    dnsRrsetCount: document.getElementById("dns-rrset-count"),
    dnsRrsetSize: document.getElementById("dns-rrset-size"),
    dnsMsgCount: document.getElementById("dns-msg-count"),
    dnsMsgSize: document.getElementById("dns-msg-size"),
    dnsKeyCount: document.getElementById("dns-key-count"),
    fwStatus: document.getElementById("fw-status"),
    fwIncoming: document.getElementById("fw-incoming"),
    fwOutgoing: document.getElementById("fw-outgoing"),
    fwRules: document.getElementById("fw-rules"),
    fwBlocks: document.getElementById("fw-blocks"),
    fwAllows: document.getElementById("fw-allows"),
    fwLogging: document.getElementById("fw-logging-state"),
    fwSearch: document.getElementById("fw-search"),
    fwRulesBody: document.querySelector("#fw-rules-table tbody"),
    fwRule: document.getElementById("fw-rule"),
    fwAdd: document.getElementById("fw-add"),
    fwAddCustom: document.getElementById("fw-add-custom"),
    fwBaseline: document.getElementById("fw-baseline"),
    fwReset: document.getElementById("fw-reset"),
    fwHint: document.getElementById("fw-hint"),
    fwAction: document.getElementById("fw-action"),
    fwDirection: document.getElementById("fw-direction"),
    fwIface: document.getElementById("fw-iface"),
    fwFamily: document.getElementById("fw-family"),
    fwFrom: document.getElementById("fw-from"),
    fwProto: document.getElementById("fw-proto"),
    fwPort: document.getElementById("fw-port"),
    fwSourcesBody: document.querySelector("#fw-sources tbody"),
    fwPortsBody: document.querySelector("#fw-ports tbody"),
    fwEventsBody: document.querySelector("#fw-events tbody"),
    csActive: document.getElementById("cs-active"),
    csBans: document.getElementById("cs-bans"),
    csBouncers: document.getElementById("cs-bouncers"),
    csExpiring: document.getElementById("cs-expiring"),
    csDecisionsBody: document.querySelector("#cs-decisions-table tbody"),
    csBouncersBody: document.querySelector("#cs-bouncers-table tbody"),
    csAlertsBody: document.querySelector("#cs-alerts-table tbody"),
    cblInput: document.getElementById("cbl-input"),
    cblAdd: document.getElementById("cbl-add"),
    cblStatus: document.getElementById("cbl-status"),
    cblFile: document.getElementById("cbl-file"),
    cblBody: document.querySelector("#cbl-body"),
    cblEmpty: document.getElementById("cbl-empty"),
    cbanBody: document.querySelector("#cban-body"),
    cbanGenerated: document.getElementById("cban-generated"),
    cbanSub: document.getElementById("cban-sub"),
    cbanStatus: document.getElementById("cban-status"),
    cbanBanAll: document.getElementById("cban-ban-all"),
    csBanModal: document.getElementById("cs-ban-modal"),
    csBanTitle: document.getElementById("cs-ban-title"),
    csBanTarget: document.getElementById("cs-ban-target"),
    csBanDuration: document.getElementById("cs-ban-duration"),
    csBanConfirm: document.getElementById("cs-ban-confirm"),
    csBanCancel: document.getElementById("cs-ban-cancel"),
    csBanClose: document.getElementById("cs-ban-close"),
    csBanStatus: document.getElementById("cs-ban-status"),
    bwDown: document.getElementById("bw-down"),
    bwUp: document.getElementById("bw-up"),
    bwWindow: document.getElementById("bw-window"),
    bwSamples: document.getElementById("bw-samples"),
    bwClientsBody: document.querySelector("#bw-clients-body"),
    bwClientsEmpty: document.getElementById("bw-clients-empty"),
    secHits: document.getElementById("sec-hits"),
    secIps: document.getElementById("sec-ips"),
    secCountries: document.getElementById("sec-countries"),
    secRate: document.getElementById("sec-rate"),
    secGeoHint: document.getElementById("sec-geo-hint"),
    secCountriesBody: document.querySelector("#sec-countries-body"),
    secIpsBody: document.querySelector("#sec-ips-body"),
    secAutoban: document.getElementById("sec-autoban"),
    secAutobanThreshold: document.getElementById("sec-autoban-threshold"),
    secAutobanChip: document.getElementById("sec-autoban-chip"),
    secBanStatus: document.getElementById("sec-ban-status"),
    secEventsBody: null,
    secEventCount: null,
    secSuricataBody: document.querySelector("#sec-suricata-body"),
    secSuricataHint: document.getElementById("sec-suricata-hint"),
    secSuricataTabs: document.getElementById("sec-suricata-tabs"),
    secZeekBody: document.querySelector("#sec-zeek-body"),
    secZeekHint: document.getElementById("sec-zeek-hint"),
    secAideHint: document.getElementById("sec-aide-hint"),
    secAideSummary: document.getElementById("sec-aide-summary"),
    secAideRun: document.getElementById("sec-aide-run"),
    secAideUpdate: document.getElementById("sec-aide-update"),
    secAideBody: document.getElementById("sec-aide-body"),
    secHoneyHint: document.getElementById("sec-honey-hint"),
    secHoneySummary: document.getElementById("sec-honey-summary"),
    secHoneyToggle: document.getElementById("sec-honey-toggle"),
    secHoneyPorts: document.getElementById("sec-honey-ports"),
    secHoneyAutoban: document.getElementById("sec-honey-autoban"),
    secHoneyThreshold: document.getElementById("sec-honey-threshold"),
    secHoneyApply: document.getElementById("sec-honey-apply"),
    secHoneyBody: document.getElementById("sec-honey-body"),
    secHoneyChips: document.getElementById("sec-honey-chips"),
    secHoneyMeta: document.getElementById("sec-honey-meta"),
    secTripCard: document.getElementById("sec-trip-card"),
    secTripHint: document.getElementById("sec-trip-hint"),
    secTripDot: document.getElementById("sec-trip-dot"),
    secTripBadge: document.getElementById("sec-trip-badge"),
    secTripMaster: document.getElementById("sec-trip-master"),
    secTripMasterNote: document.getElementById("sec-trip-master-note"),
    secTripStrength: document.getElementById("sec-trip-strength"),
    secTripStrengthNote: document.getElementById("sec-trip-strength-note"),
    secTripNotifyLog: document.getElementById("sec-trip-notify-log"),
    secTripNotifyWin: document.getElementById("sec-trip-notify-win"),
    secTripNotifySave: document.getElementById("sec-trip-notify-save"),
    secTripChecks: document.getElementById("sec-trip-checks"),
    secTripChecksNote: document.getElementById("sec-trip-checks-note"),
    secTripLater: document.getElementById("sec-trip-later"),
    secTripHistBody: document.getElementById("sec-trip-hist-body"),
    secTripHistCheck: document.getElementById("sec-trip-hist-check"),
    secTripHistAction: document.getElementById("sec-trip-hist-action"),
    secTripHistPrev: document.getElementById("sec-trip-hist-prev"),
    secTripHistNext: document.getElementById("sec-trip-hist-next"),
    secTripHistRange: document.getElementById("sec-trip-hist-range"),
    secTripHistRangeSel: document.getElementById("sec-trip-hist-range-sel"),
    secTripHistCsv: document.getElementById("sec-trip-hist-csv"),
    secTripHistJson: document.getElementById("sec-trip-hist-json"),
    secTripHistNote: document.getElementById("sec-trip-hist-note"),
    secTripMessage: document.getElementById("sec-trip-message"),
    secTripMsgTitle: document.getElementById("sec-trip-msg-title"),
    secTripMsgMeta: document.getElementById("sec-trip-msg-meta"),
    secTripMsgSev: document.getElementById("sec-trip-msg-sev"),
    secTripMsgReason: document.getElementById("sec-trip-msg-reason"),
    secTripMsgGrid: document.getElementById("sec-trip-msg-grid"),
    secTripResolve: document.getElementById("sec-trip-resolve"),
    secTripPass: document.getElementById("sec-trip-pass"),
    secTripResolveBtn: document.getElementById("sec-trip-resolve-btn"),
    secTripHealth: document.getElementById("sec-trip-health"),
    secTripHealthText: document.getElementById("sec-trip-health-text"),
    secTripNotice: document.getElementById("sec-trip-notice"),
    tripBanner: document.getElementById("trip-banner"),
    secCanaryHint: document.getElementById("sec-canary-hint"),
    secCanaryToggle: document.getElementById("sec-canary-toggle"),
    secCanarySummary: document.getElementById("sec-canary-summary"),
    secCanaryBody: document.getElementById("sec-canary-body"),
    secCanaryChips: document.getElementById("sec-canary-chips"),
    secCanaryMeta: document.getElementById("sec-canary-meta"),
    secQuicBody: document.querySelector("#sec-quic-body"),
    secQuicHint: document.getElementById("sec-quic-hint"),
    dmDomain: document.getElementById("dm-domain"),
    dmIp: document.getElementById("dm-ip"),
    dmPort: document.getElementById("dm-port"),
    dmNote: document.getElementById("dm-note"),
    dmAdd: document.getElementById("dm-add"),
    dmCancel: document.getElementById("dm-cancel"),
    dmHint: document.getElementById("dm-hint"),
    dmBody: document.querySelector("#dm-body"),
    dmCount: document.getElementById("dm-count"),
    dmPorts: document.getElementById("dm-ports"),
    dmStatus: document.getElementById("dm-status"),
    dmImportAll: document.getElementById("dm-import-all"),
    wgUnconfigured: document.getElementById("wg-unconfigured"),
    wgConfigured: document.getElementById("wg-configured"),
    wgSetupForm: document.getElementById("wg-setup-form"),
    wgSetupBtn: document.getElementById("wg-setup-btn"),
    wgSetupError: document.getElementById("wg-setup-error"),
    wgSetupAddress: document.getElementById("wg-setup-address"),
    wgSetupPort: document.getElementById("wg-setup-port"),
    wgSetupDns: document.getElementById("wg-setup-dns"),
    wgSetupAllowed: document.getElementById("wg-setup-allowed"),
    wgSetupEndpoint: document.getElementById("wg-setup-endpoint"),
    wgSetupKeepalive: document.getElementById("wg-setup-keepalive"),
    wgState: document.getElementById("wg-state"),
    wgEndpoint: document.getElementById("wg-endpoint"),
    wgPeers: document.getElementById("wg-peers"),
    wgTransfer: document.getElementById("wg-transfer"),
    wgHint: document.getElementById("wg-hint"),
    wgAddPeer: document.getElementById("wg-add-peer"),
    wgPeersBody: document.querySelector("#wg-peers-body"),
    wgPeerNote: document.getElementById("wg-peer-note"),
    wgModal: document.getElementById("wg-modal"),
    wgModalTitle: document.getElementById("wg-modal-title"),
    wgQr: document.getElementById("wg-qr"),
    wgModalText: document.getElementById("wg-modal-text"),
    wgModalDownload: document.getElementById("wg-modal-download"),
    wgModalCopy: document.getElementById("wg-modal-copy"),
    wgModalClose: document.getElementById("wg-modal-close"),
    wgModalClose2: document.getElementById("wg-modal-close2"),
    blDomains: document.getElementById("bl-domains"),
    blSources: document.getElementById("bl-sources"),
    blStatus: document.getElementById("bl-status"),
    blUpdated: document.getElementById("bl-updated"),
    blQueries: document.getElementById("bl-queries"),
    blBlocked: document.getElementById("bl-blocked"),
    blUrl: document.getElementById("bl-url"),
    blAdd: document.getElementById("bl-add"),
    blUpdate: document.getElementById("bl-update"),
    blBody: document.getElementById("bl-body"),
    blEmpty: document.getElementById("bl-empty"),
    blLog: document.getElementById("bl-log"),
    blHint: document.getElementById("bl-hint"),
    wlDomain: document.getElementById("wl-domain"),
    wlAdd: document.getElementById("wl-add"),
    wlBody: document.getElementById("wl-body"),
    wlEmpty: document.getElementById("wl-empty"),
    rpzDomain: document.getElementById("rpz-domain"),
    rpzMatch: document.getElementById("rpz-match"),
    rpzAction: document.getElementById("rpz-action"),
    rpzTarget: document.getElementById("rpz-target"),
    rpzAdd: document.getElementById("rpz-add"),
    rpzApply: document.getElementById("rpz-apply"),
    rpzBody: document.getElementById("rpz-body"),
    rpzEmpty: document.getElementById("rpz-empty"),
    rpzHint: document.getElementById("rpz-hint"),
    rpzBulk: document.getElementById("rpz-bulk"),
    rpzBulkRow: document.getElementById("rpz-bulk-row"),
    rpzBulkText: document.getElementById("rpz-bulk-text"),
    rpzBulkGo: document.getElementById("rpz-bulk-go"),
    rpzfUrl: document.getElementById("rpzf-url"),
    rpzfName: document.getElementById("rpzf-name"),
    rpzfAdd: document.getElementById("rpzf-add"),
    rpzfRefresh: document.getElementById("rpzf-refresh"),
    rpzfBody: document.getElementById("rpzf-body"),
    rpzfEmpty: document.getElementById("rpzf-empty"),
    rpzaStats: document.getElementById("rpza-stats"),
    rpzaBody: document.getElementById("rpza-body"),
    rpzaEmpty: document.getElementById("rpza-empty"),
    sysHost: document.getElementById("sys-host"),
    sysHostEdit: document.getElementById("sys-host-edit"),
    sysEditKea: document.getElementById("sys-edit-kea"),
    cfgModal: document.getElementById("cfg-modal"),
    cfgModalTitle: document.getElementById("cfg-modal-title"),
    cfgModalText: document.getElementById("cfg-modal-text"),
    cfgModalHint: document.getElementById("cfg-modal-hint"),
    cfgModalSave: document.getElementById("cfg-modal-save"),
    cfgModalClose: document.getElementById("cfg-modal-close"),
    cfgModalCancel: document.getElementById("cfg-modal-cancel"),
    sysUpdDistro: document.getElementById("sys-upd-distro"),
    sysUpdKernel: document.getElementById("sys-upd-kernel"),
    sysUpdChecked: document.getElementById("sys-upd-checked"),
    sysUpdLast: document.getElementById("sys-upd-last"),
    sysUpdCount: document.getElementById("sys-upd-count"),
    sysUpdCard: document.getElementById("sys-updates-card"),
    sysUpdChip: document.getElementById("sys-upd-chip"),
    sysUpdCheck: document.getElementById("sys-upd-check"),
    sysUpdApply: document.getElementById("sys-upd-apply"),
    sysUpdNote: document.getElementById("sys-upd-note"),
    sysUpdProgress: document.getElementById("sys-upd-progress"),
    sysUpdBar: document.getElementById("sys-upd-bar"),
    sysUpdStatus: document.getElementById("sys-upd-status"),
    sysUpdLog: document.getElementById("sys-upd-log"),
    sysReboot: document.getElementById("sys-reboot"),
    logSource: document.getElementById("log-source"),
    logPriority: document.getElementById("log-priority"),
    logLines: document.getElementById("log-lines"),
    logRefresh: document.getElementById("log-refresh"),
    logFollow: document.getElementById("log-follow"),
    logCopy: document.getElementById("log-copy"),
    logLive: document.getElementById("log-live"),
    logView: document.getElementById("log-view"),
    logMeta: document.getElementById("log-meta"),
    bkSysCreate: document.getElementById("bk-sys-create"),
    bkSysBody: document.getElementById("bk-sys-body"),
    bkSysMsg: document.getElementById("bk-sys-msg"),
    bkSysProgress: document.getElementById("bk-sys-progress"),
    bkSysBar: document.getElementById("bk-sys-bar"),
    bkSysStatus: document.getElementById("bk-sys-status"),
    bkSysItems: document.getElementById("bk-sys-items"),
    bkSysContents: document.getElementById("bk-sys-contents"),
    bkSysFile: document.getElementById("bk-sys-file"),
    bkSysUpload: document.getElementById("bk-sys-upload"),
    bkSysContentsTitle: document.getElementById("bk-sys-contents-title"),
    bkSysFiles: document.getElementById("bk-sys-files"),
    bkSysSel: document.getElementById("bk-sys-sel"),
    bkSysCount: document.getElementById("bk-sys-count"),
    bkSysFilesSearch: document.getElementById("bk-sys-files-search"),
    bkSysFilesCount: document.getElementById("bk-sys-files-count"),
    bkSysFilesEmpty: document.getElementById("bk-sys-files-empty"),
    bkSysDrop: document.getElementById("bk-sys-drop"),
    bkSysFileHint: document.getElementById("bk-sys-file-hint"),
    bkSysLastErr: document.getElementById("bk-sys-lasterr"),
    bkSysPreview: document.getElementById("bk-sys-preview"),
    bkSchedOn: document.getElementById("bk-sched-on"),
    bkSchedFreq: document.getElementById("bk-sched-freq"),
    bkSchedWd: document.getElementById("bk-sched-wd"),
    bkSchedWdWrap: document.getElementById("bk-sched-wd-wrap"),
    bkSchedTime: document.getElementById("bk-sched-time"),
    bkSched: document.getElementById("bk-sched"),
    bkStaleDays: document.getElementById("bk-stale-days"),
    bkUsbAfter: document.getElementById("bk-usb-after"),
    bkSettingsSave: document.getElementById("bk-settings-save"),
    bkSchedStatus: document.getElementById("bk-sched-status"),
    bkEncStatus: document.getElementById("bk-enc-status"),
    bkEncPw: document.getElementById("bk-enc-pw"),
    bkEncPw2: document.getElementById("bk-enc-pw2"),
    bkEncSet: document.getElementById("bk-enc-set"),
    bkEncRemove: document.getElementById("bk-enc-remove"),
    bkUsbStatus: document.getElementById("bk-usb-status"),
    bkUsbCopy: document.getElementById("bk-usb-copy"),
    bkUsbCheck: document.getElementById("bk-usb-check"),
    bkUsbFiles: document.getElementById("bk-usb-files"),
    bkSysSvc: document.getElementById("bk-sys-svc"),
    bkSysPickAll: document.getElementById("bk-sys-pick-all"),
    bkSysPickNone: document.getElementById("bk-sys-pick-none"),
    bkSysMulti: document.getElementById("bk-sys-multi"),
    bkSysIntegrity: document.getElementById("bk-sys-integrity"),
    bkSysUploadPw: document.getElementById("bk-sys-upload-pw"),
    bkSysPbar: document.getElementById("bk-sys-pbar"),
    bkLive: document.getElementById("bk-live"),
    bkPresets: document.getElementById("bk-presets"),
    bkListFilter: document.getElementById("bk-list-filter"),
    bkCreateCard: document.getElementById("bk-create-card"),
    bkUploadCard: document.getElementById("bk-upload-card"),
    bkBrowseCard: document.getElementById("bk-browse-card"),
    bkBrowsePick: document.getElementById("bk-browse-pick"),
    bkBrowseGo: document.getElementById("bk-browse-go"),
    bkBrowseEmpty: document.getElementById("bk-browse-empty"),
    bkSanPick: document.getElementById("bk-san-pick"),
    bkSanGo: document.getElementById("bk-san-go"),
    bkStaleSave: document.getElementById("bk-stale-save"),
    bkStaleStatus: document.getElementById("bk-stale-status"),
    bkRetPinned: document.getElementById("bk-ret-pinned"),
    bkAuditBody: document.getElementById("bk-audit-body"),
    sysCpu: document.getElementById("sys-cpu"),
    sysMem: document.getElementById("sys-mem"),
    sysUptime: document.getElementById("sys-uptime"),
    sysLoad: document.getElementById("sys-load"),
    sysDisk: document.getElementById("sys-disk"),
    sysSwap: document.getElementById("sys-swap"),
    sysOs: document.getElementById("sys-os"),
    sysRebootUptime: document.getElementById("sys-reboot-uptime"),
    sysRebootBoot: document.getElementById("sys-reboot-boot"),
    sysRebootChip: document.getElementById("sys-reboot-chip"),
    sysServicesCard: document.getElementById("sys-services-card"),
    sysSvcChip: document.getElementById("sys-svc-chip"),
    sqmStatus: document.getElementById("sqm-status"),
    sqmStatusNote: document.getElementById("sqm-status-note"),
    sqmWan: document.getElementById("sqm-wan"),
    sqmDown: document.getElementById("sqm-down"),
    sqmUp: document.getElementById("sqm-up"),
    sqmDrops: document.getElementById("sqm-drops"),
    sqmDownIn: document.getElementById("sqm-down-in"),
    sqmUpIn: document.getElementById("sqm-up-in"),
    sqmApply: document.getElementById("sqm-apply"),
    sqmTest: document.getElementById("sqm-test"),
    sqmHint: document.getElementById("sqm-hint"),
    sqmTestBox: document.getElementById("sqm-test-box"),
    sqmTestStage: document.getElementById("sqm-test-stage"),
    sqmTestResult: document.getElementById("sqm-test-result"),
    sysInterfacesBody: document.querySelector("#sys-interfaces tbody"),
    sysServicesBody: document.querySelector("#sys-services tbody"),
    sysSvcRefresh: document.getElementById("sys-svc-refresh"),
    svcTabs: document.getElementById("svc-tabs"),
    sysPoolsBody: document.querySelector("#sys-pools tbody"),
    sysPoolsNote: document.getElementById("sys-pools-note"),
    sysPoolAdd: document.getElementById("sys-pool-add"),
    sysFfInfo: document.getElementById("sys-ff-info"),
    sysDetail: document.getElementById("sys-detail"),
    ovCpu: document.getElementById("ov-cpu"),
    ovMem: document.getElementById("ov-mem"),
    ovDisk: document.getElementById("ov-disk"),
    ovUptime: document.getElementById("ov-uptime"),
    ovClients: document.getElementById("ov-clients"),
    ovDnsBlocked: document.getElementById("ov-dns-blocked"),
    ovFwBlocks: document.getElementById("ov-fw-blocks"),
    ovAttacks: document.getElementById("ov-attacks"),
    ovLatNow: document.getElementById("ov-lat-now"),
    ovLatPeak: document.getElementById("ov-lat-peak"),
    ovLatLoss: document.getElementById("ov-lat-loss"),
    ovLatJitter: document.getElementById("ov-lat-jitter"),
    ovWanIp: document.getElementById("ov-wan-ip"),
    ovWgPeers: document.getElementById("ov-wg-peers"),
    ovWgToggle: document.getElementById("ov-wg-toggle"),
    ovWgToggleLabel: document.getElementById("ov-wg-toggle-label"),
    ovWgState: document.getElementById("ov-wg-state"),
    ovWgUnit: document.getElementById("ov-wg-unit"),
    ovWgFoot: document.getElementById("ov-wg-foot"),
    ovWanGrid: document.getElementById("ov-wan-grid"),
    ovResHint: document.getElementById("ov-res-hint"),
    ovBwHint: document.getElementById("ov-bw-hint"),
    ovLatHint: document.getElementById("ov-lat-hint"),
    ovJitHint: document.getElementById("ov-jit-hint"),
    ovJitChart: document.getElementById("ov-jit-chart"),
    ovResChart: document.getElementById("ov-res-chart"),
    ovBwChart: document.getElementById("ov-bw-chart"),
    ovResCpu: document.getElementById("ov-res-cpu"),
    ovResMem: document.getElementById("ov-res-mem"),
    ovBwDown: document.getElementById("ov-bw-down"),
    ovBwUp: document.getElementById("ov-bw-up"),
    ovLatChart: document.getElementById("ov-lat-chart"),
    ovLatAvg: document.getElementById("ov-lat-avg"),
    ovLatMax: document.getElementById("ov-lat-max"),
    ovJitMdev: document.getElementById("ov-jit-mdev"),
    ovPieSinkhole: document.getElementById("ov-pie-sinkhole"),
    ovPieQtypes: document.getElementById("ov-pie-qtypes"),
    ovPieIpv: document.getElementById("ov-pie-ipv"),
    ovPieMem: document.getElementById("ov-pie-mem"),
    ovPieFw: document.getElementById("ov-pie-fw"),
    ovPieCountries: document.getElementById("ov-pie-countries"),
    ovPieBw: document.getElementById("ov-pie-bw"),
    ovPieCache: document.getElementById("ov-pie-cache"),
    ovGeoHint: document.getElementById("ov-geo-hint"),
    ovTalkersBody: document.querySelector("#ov-talkers-body"),
    ovSuricataBody: document.querySelector("#ov-suricata-body"),
    ovSuricataHint: document.getElementById("ov-suricata-hint"),
    themeGrid: document.getElementById("theme-grid"),
    themeActiveHint: document.getElementById("theme-active-hint"),
    themeFile: document.getElementById("theme-file"),
    themeUploadBtn: document.getElementById("theme-upload-btn"),
    themeUploadMsg: document.getElementById("theme-upload-msg"),
    themeFormatSample: document.getElementById("theme-format-sample"),
    loginGate: document.getElementById("login-gate"),
    loginForm: document.getElementById("login-form"),
    loginUser: document.getElementById("login-user"),
    loginPass: document.getElementById("login-pass"),
    loginError: document.getElementById("login-error"),
    loginBtn: document.getElementById("login-btn"),
    loginHeading: document.getElementById("login-heading"),
    loginSub: document.getElementById("login-sub"),
    loginTotpLabel: document.getElementById("login-totp-label"),
    loginTotp: document.getElementById("login-totp"),
    logoutBtn: document.getElementById("logout-btn"),
    userMenu: document.getElementById("user-menu"),
    userMenuBtn: document.getElementById("user-menu-btn"),
    userMenuPop: document.getElementById("user-menu-pop"),
    userMenuName: document.getElementById("user-menu-name"),
    userMenuRole: document.getElementById("user-menu-role"),
    incidentWrap: document.getElementById("incident-wrap"),
    incidentBell: document.getElementById("incident-bell"),
    incidentBadge: document.getElementById("incident-badge"),
    incidentPanel: document.getElementById("incident-panel"),
    incidentList: document.getElementById("incident-list"),
    incidentSummary: document.getElementById("incident-summary"),
    incidentUpdated: document.getElementById("incident-updated"),
    incidentAckAll: document.getElementById("incident-ack-all"),
    incidentSettings: document.getElementById("incident-settings"),
    alertsEnabled: document.getElementById("alerts-enabled"),
    alertsWebhook: document.getElementById("alerts-webhook"),
    alertsNtfy: document.getElementById("alerts-ntfy"),
    alertsSeverity: document.getElementById("alerts-severity"),
    alertsResolved: document.getElementById("alerts-resolved"),
    alertsWebDown: document.getElementById("alerts-webdown"),
    alertsSave: document.getElementById("alerts-save"),
    alertsTest: document.getElementById("alerts-test"),
    alertsMsg: document.getElementById("alerts-msg"),
    alertsHint: document.getElementById("alerts-hint"),
    userAvatarImg: document.getElementById("user-avatar-img"),
    userAvatarInitials: document.getElementById("user-avatar-initials"),
    avatarFile: document.getElementById("avatar-file"),
    avatarSave: document.getElementById("avatar-save"),
    avatarRemove: document.getElementById("avatar-remove"),
    avatarPreviewImg: document.getElementById("avatar-preview-img"),
    avatarPreviewInitials: document.getElementById("avatar-preview-initials"),
    avatarMsg: document.getElementById("avatar-msg"),
    acctHint: document.getElementById("acct-hint"),
    pwOpen: document.getElementById("pw-open"),
    umCurrent: document.getElementById("um-current"),
    umCurrentField: document.getElementById("um-current-field"),
    usersCard: document.getElementById("users-card"),
    usersAdmin: document.getElementById("users-admin"),
    usersSearch: document.getElementById("users-search"),
    usersCount: document.getElementById("users-count"),
    usersTbody: document.getElementById("users-tbody"),
    nuOpen: document.getElementById("nu-open"),
    usersMsg: document.getElementById("users-msg"),
    totpCard: document.getElementById("totp-card"),
    totpBadge: document.getElementById("totp-badge"),
    totpStartBtn: document.getElementById("totp-start-btn"),
    totpEnroll: document.getElementById("totp-enroll"),
    totpQr: document.getElementById("totp-qr"),
    totpSecret: document.getElementById("totp-secret"),
    totpCode: document.getElementById("totp-code"),
    totpConfirmBtn: document.getElementById("totp-confirm-btn"),
    totpCancelBtn: document.getElementById("totp-cancel-btn"),
    totpDisableRow: document.getElementById("totp-disable-row"),
    totpDisableUser: document.getElementById("totp-disable-user"),
    totpDisablePass: document.getElementById("totp-disable-pass"),
    totpDisableCode: document.getElementById("totp-disable-code"),
    totpDisableBtn: document.getElementById("totp-disable-btn"),
    totpMsg: document.getElementById("totp-msg"),
    userModal: document.getElementById("user-modal"),
    userModalTitle: document.getElementById("user-modal-title"),
    userModalClose: document.getElementById("user-modal-close"),
    umName: document.getElementById("um-name"),
    umFullname: document.getElementById("um-fullname"),
    umPass: document.getElementById("um-pass"),
    umPass2: document.getElementById("um-pass2"),
    umPassField: document.getElementById("um-pass-field"),
    umPass2Field: document.getElementById("um-pass2-field"),
    umPassLabel: document.getElementById("um-pass-label"),
    umRole: document.getElementById("um-role"),
    umRoleField: document.getElementById("um-role-field"),
    umEnabled: document.getElementById("um-enabled"),
    umEnabledField: document.getElementById("um-enabled-field"),
    umMsg: document.getElementById("um-msg"),
    umSave: document.getElementById("um-save"),
    umCancel: document.getElementById("um-cancel"),
    routerLat: document.getElementById("router-lat"),
    routerLon: document.getElementById("router-lon"),
    routerLocSave: document.getElementById("router-loc-save"),
    routerLocMsg: document.getElementById("router-loc-msg"),
  };

  const TYPE_LABEL = { 0: "Dynamic", 1: "Reserved", 2: "Reserved-Declined" };
  const OS_ICONS = {
    windows: {
      label: "Windows",
      svg: `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
        <path d="M0 3.449L9.75 2.1v9.451H0m10.949-9.602L24 0v11.4H10.949M0 12.6h9.75v9.451L0 20.699M10.949 12.6H24V24l-12.9-1.801" fill="currentColor"/>
      </svg>`,
      color: "#0078d4",
    },
    mac: {
      label: "macOS",
      svg: `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" fill="currentColor">
        <path d="M18.71 19.5c-.83 1.24-1.71 2.45-3.05 2.47-1.34.03-1.77-.79-3.29-.79-1.53 0-2 .77-3.27.82-1.31.05-2.3-1.32-3.14-2.53C4.25 17 2.94 12.45 4.7 9.39c.87-1.52 2.43-2.48 4.12-2.51 1.28-.02 2.5.87 3.29.87.78 0 2.26-1.07 3.8-.91.65.03 2.47.26 3.64 1.98-.09.06-2.17 1.28-2.15 3.81.03 3.02 2.65 4.03 2.68 4.04-.03.07-.42 1.44-1.38 2.83M13 3.5c.73-.83 1.94-1.46 2.94-1.5.13 1.17-.34 2.35-1.04 3.19-.69.85-1.83 1.51-2.95 1.42-.15-1.15.41-2.35 1.05-3.11"/>
      </svg>`,
      color: "#aaaaaa",
    },
    apple: {
      label: "iOS / iPadOS",
      svg: `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" fill="currentColor">
        <path d="M18.71 19.5c-.83 1.24-1.71 2.45-3.05 2.47-1.34.03-1.77-.79-3.29-.79-1.53 0-2 .77-3.27.82-1.31.05-2.3-1.32-3.14-2.53C4.25 17 2.94 12.45 4.7 9.39c.87-1.52 2.43-2.48 4.12-2.51 1.28-.02 2.5.87 3.29.87.78 0 2.26-1.07 3.8-.91.65.03 2.47.26 3.64 1.98-.09.06-2.17 1.28-2.15 3.81.03 3.02 2.65 4.03 2.68 4.04-.03.07-.42 1.44-1.38 2.83M13 3.5c.73-.83 1.94-1.46 2.94-1.5.13 1.17-.34 2.35-1.04 3.19-.69.85-1.83 1.51-2.95 1.42-.15-1.15.41-2.35 1.05-3.11"/>
      </svg>`,
      color: "#6e6e73",
    },
    android: {
      label: "Android",
      svg: `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" fill="currentColor">
        <path d="M6 18c0 .55.45 1 1 1h1v3.5c0 .83.67 1.5 1.5 1.5S11 23.33 11 22.5V19h2v3.5c0 .83.67 1.5 1.5 1.5s1.5-.67 1.5-1.5V19h1c.55 0 1-.45 1-1V8H6v10zm-2.5-2C2.67 16 2 15.33 2 14.5v-5C2 8.67 2.67 8 3.5 8S5 8.67 5 9.5v5c0 .83-.67 1.5-1.5 1.5zm17 0c-.83 0-1.5-.67-1.5-1.5v-5c0-.83.67-1.5 1.5-1.5s1.5.67 1.5 1.5v5c0 .83-.67 1.5-1.5 1.5zM15.53 2.16l1.3-1.3c.2-.2.2-.51 0-.71-.2-.2-.51-.2-.71 0l-1.48 1.48A5.84 5.84 0 0 0 12 1c-.96 0-1.86.23-2.66.63L7.85.15c-.2-.2-.51-.2-.71 0-.2.2-.2.51 0 .71l1.31 1.31C7.14 3.45 6 5.17 6 7h12c0-1.83-1.14-3.55-2.47-4.84zM10 5H9V4h1v1zm5 0h-1V4h1v1z"/>
      </svg>`,
      color: "#3ddc84",
    },
    chromebook: {
      label: "ChromeOS",
      svg: `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
        <circle cx="12" cy="12" r="3.5" fill="#4285f4"/>
        <path d="M12 2a10 10 0 0 1 8.66 5H12a5 5 0 0 0-4.33 2.5L5.1 5.68A9.97 9.97 0 0 1 12 2z" fill="#ea4335"/>
        <path d="M2 12a10 10 0 0 1 3.1-7.32l3.57 6.18A5 5 0 0 0 12 17v5A10 10 0 0 1 2 12z" fill="#34a853"/>
        <path d="M12 17a5 5 0 0 0 4.33-2.5l3.57 6.18A10 10 0 0 1 12 22v-5z" fill="#fbbc05"/>
        <path d="M12 22v-5a5 5 0 0 0 4.33-2.5l3.57-6.18C21.27 9.8 22 10.85 22 12A10 10 0 0 1 12 22z" fill="#fbbc05"/>
      </svg>`,
      color: "#4285f4",
    },
    linux: {
      label: "Linux",
      svg: `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" fill="currentColor">
        <path d="M20.581 19.049c-.55-.446-.76-1.22-.809-1.843-.053-.69.009-1.304-.5-1.966-.35-.451-.648-.655-.74-1.278-.08-.54.04-1.104.055-1.644.022-.726-.317-1.273-.861-1.67-.88-.635-.843-1.044-.843-1.044S17.482 2.831 12 2.831 6.118 9.604 6.118 9.604s.037.409-.843 1.044c-.544.397-.883.944-.861 1.67.015.54.135 1.104.055 1.644-.092.623-.39.827-.74 1.278-.509.662-.447 1.276-.5 1.966-.049.623-.259 1.397-.809 1.843-.55.446-.717 1.268.034 1.49.751.222 1.893.151 2.451-.518.557-.669.469-1.492.469-1.492.304.085.711.152 1.255.152.544 0 .951-.067 1.255-.152 0 0-.088.823.469 1.492.558.669 1.7.74 2.451.518.751-.222.584-1.044.034-1.49zM12 4.062c.737 0 .992.459.992.459L12 5.5l-.992-.979s.255-.459.992-.459zm-2.5 7.438c-.552 0-1-.675-1-1.5s.448-1.5 1-1.5 1 .675 1 1.5-.448 1.5-1 1.5zm5 0c-.552 0-1-.675-1-1.5s.448-1.5 1-1.5 1 .675 1 1.5-.448 1.5-1 1.5z"/>
      </svg>`,
      color: "#f5a623",
    },
    other: {
      label: "Network Device",
      svg: `<svg viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg" fill="currentColor">
        <path d="M1 9l2 2c4.97-4.97 13.03-4.97 18 0l2-2C16.93 2.93 7.08 2.93 1 9zm8 8l3 3 3-3a4.237 4.237 0 0 0-6 0zm-4-4 2 2a7.074 7.074 0 0 1 10 0l2-2C15.14 9.14 8.87 9.14 5 13z"/>
      </svg>`,
      color: "#8b949e",
    },
  };
  const VIEW_TITLES = {
    overview: "Overview",
    clients: "DHCP Clients",
    dns: "DNS (Unbound)",
    domains: "Local Domains",
    blocklists: "Blocklists",
    firewall: "Firewall (UFW)",
    interfaces: "Interfaces",
    security: "Security",
    wireguard: "WireGuard",
    crowdsec: "CrowdSec",
    bandwidth: "Bandwidth",
    system: "System",
    backups: "Backups",
    logs: "Logs",
    settings: "Settings",
    ai: "AI Assistant",
  };

  const esc = (s) =>
    String(s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));

  function formatDuration(sec) {
    if (sec === null || sec === undefined || isNaN(sec)) return "—";
    sec = Math.floor(sec);
    if (sec <= 0) return "Expired";
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m`;
    return `${sec}s`;
  }

  function formatRelative(ts) {
    if (!ts) return "—";
    const diff = Math.floor(Date.now() / 1000 - ts);
    if (diff < 60) return "just now";
    if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
    if (diff < 86400) return `${Math.floor(diff / 3600)}h ago`;
    return `${Math.floor(diff / 86400)}d ago`;
  }

  function formatDateTime(ts) {
    if (!ts) return "";
    return new Date(ts * 1000).toLocaleString();
  }

  function formatTime(ts) {
    if (!ts) return "—";
    return new Date(ts * 1000).toLocaleTimeString();
  }

  function flagEmoji(iso) {
    if (!iso || iso.length !== 2 || iso === "??") return "🌐";
    return String.fromCodePoint(
      ...iso.toUpperCase().split("").map((c) => 0x1f1a5 + c.charCodeAt(0))
    );
  }

  function formatNumber(n) {
    return new Intl.NumberFormat().format(Math.round(n || 0));
  }

  function formatBytes(n) {
    n = n || 0;
    if (n < 1024) return `${n} B`;
    if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
    if (n < 1073741824) return `${(n / 1048576).toFixed(1)} MB`;
    if (n < 1099511627776) return `${(n / 1073741824).toFixed(2)} GB`;
    return `${(n / 1099511627776).toFixed(2)} TB`;
  }

  function formatBits(bps) {
    if (bps >= 1e9) return (bps / 1e9).toFixed(2) + " Gbps";
    if (bps >= 1e6) return (bps / 1e6).toFixed(2) + " Mbps";
    if (bps >= 1e3) return (bps / 1e3).toFixed(1) + " kbps";
    return Math.round(bps) + " bps";
  }

  function formatMBs(bytesPerSec) {
    const b = bytesPerSec || 0;
    if (b >= 1048576) return (b / 1048576).toFixed(2) + " MB/s";
    if (b >= 1024) return (b / 1024).toFixed(1) + " KB/s";
    return b.toFixed(1) + " B/s";
  }

  function formatUptime(sec) {
    sec = Math.floor(sec || 0);
    const d = Math.floor(sec / 86400);
    const h = Math.floor((sec % 86400) / 3600);
    const m = Math.floor((sec % 3600) / 60);
    if (d > 0) return `${d}d ${h}h`;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m`;
    return `${sec}s`;
  }

  function compareIp(a, b) {
    const pa = (a || "").split(".").map(Number);
    const pb = (b || "").split(".").map(Number);
    for (let i = 0; i < 4; i++) {
      const x = pa[i] || 0, y = pb[i] || 0;
      if (x !== y) return x - y;
    }
    return 0;
  }

  // ── Clients table = DHCP leases merged with the device inventory ──────
  // (device monitoring, GET /api/devices). A lease row gets its device by
  // MAC (else IP); devices without a lease (static IPs, VLAN hosts,
  // WireGuard peers, IPv6-only) are added as rows with a source badge.
  const HEALTH_RANK = { critical: 3, warning: 2, new: 1, normal: 0 };
  const HEALTH_LABEL = { critical: "Critical", warning: "Warning", new: "New", normal: "Normal" };
  const HEALTH_DOT = { critical: "dot-err", warning: "dot-warn", new: "dot-new", normal: "dot-ok" };

  function deviceSource(d) {
    if (d.kind === "wg") return "VPN";
    if (d.vlan != null || (d.zone && d.zone !== "lan")) return d.zone_name || "VLAN";
    if (!(d.ips || []).length && (d.ipv6 || []).length) return "IPv6 only";
    // "Static IP" only for a device that is here now without a lease; one
    // that is simply gone has no lease, not a static address
    return d.online ? "Static IP" : "No lease";
  }

  // A device's address now: current_ips (admins) first, else the list the
  // engine orders current-first; never an address another device holds now.
  function devCurrentV4(d) {
    const cur = (d.current_ips || []).filter((ip) => !ip.includes("/") && !ip.includes(":"));
    return cur[0] || (d.ips || [])[0] || "";
  }

  function mergeDevices(leases, devices) {
    const byMac = new Map();
    const byIp = new Map();
    devices.forEach((d) => { if (d.mac) byMac.set(String(d.mac).toLowerCase(), d); });
    // current holders claim an address before any device that only held it earlier
    devices.forEach((d) => (d.current_ips || []).forEach((ip) => { if (!byIp.has(ip)) byIp.set(ip, d); }));
    devices.forEach((d) => (d.ips || []).forEach((ip) => { if (!byIp.has(ip)) byIp.set(ip, d); }));
    const used = new Set();
    let rows = leases.map((l) => {
      const d = (l.mac && byMac.get(String(l.mac).toLowerCase())) || byIp.get(l.ip) || null;
      if (d) used.add(d.id);
      return { ...l, dev: d };
    });
    // one row per device: a second, stale lease of the same MAC (a new client
    // id got a new address; the old lease runs out later) is folded in -
    // unless it carries an Access ban, which must stay visible
    const perDev = new Map();
    rows.forEach((r) => { if (r.dev) perDev.set(r.dev.id, [...(perDev.get(r.dev.id) || []), r]); });
    const drop = new Set();
    perDev.forEach((list) => {
      if (list.length < 2) return;
      const d = list[0].dev;
      const now = devCurrentV4(d);
      const keep = list.find((r) => r.ip === now) ||
        list.slice().sort((a, b) => (b.last_seen || b.expires || 0) - (a.last_seen || a.expires || 0))[0];
      list.forEach((r) => { if (r !== keep && !r.banned) drop.add(r); });
    });
    if (drop.size) rows = rows.filter((r) => !drop.has(r));
    devices.forEach((d) => {
      if (used.has(d.id)) return;
      const v4 = devCurrentV4(d);
      rows.push({
        ip: v4 || (d.ipv6 || [])[0] || ((d.current_ips || [])[0] || "").split("/")[0],
        hostname: d.name || "", mac: d.mac || "", vendor: d.vendor || "",
        os: /apple/i.test(d.vendor || "") ? "apple" : "other",
        state: 0, type: 0, expires: null, remaining: null, last_seen: d.last_seen || null,
        banned: false, static: false, online: !!d.online, inventory: true, source: deviceSource(d), dev: d,
      });
    });
    return rows;
  }

  function devActivityTotal(l) {
    const a = l.dev && l.dev.activity;
    return a ? (a.bytes_in || 0) + (a.bytes_out || 0) : -1;
  }

  function sortLeases(leases) {
    const { sortKey: key, sortDir: dir } = state;
    const sorted = [...leases];
    sorted.sort((x, y) => {
      if (key === "ip") return compareIp(x.ip, y.ip) * dir;
      if (key === "remaining") return ((x.remaining ?? -1) - (y.remaining ?? -1)) * dir;
      if (key === "health") {
        const hx = x.dev ? (HEALTH_RANK[x.dev.health] ?? 0) * 1000 + (x.dev.risk || 0) : -1;
        const hy = y.dev ? (HEALTH_RANK[y.dev.health] ?? 0) * 1000 + (y.dev.risk || 0) : -1;
        return (hx - hy) * dir || compareIp(x.ip, y.ip);
      }
      if (key === "activity") return (devActivityTotal(x) - devActivityTotal(y)) * dir;
      if (key === "first_seen") {
        return (((x.dev && x.dev.first_seen) || 0) - ((y.dev && y.dev.first_seen) || 0)) * dir || compareIp(x.ip, y.ip);
      }
      const a = String(x[key] ?? "").toLowerCase();
      const b = String(y[key] ?? "").toLowerCase();
      return a.localeCompare(b) * dir;
    });
    return sorted;
  }

  function isFlagged(l) {
    return !!(l.dev && (l.dev.health === "warning" || l.dev.health === "critical" || l.dev.quarantine));
  }

  // ── DHCP > Devices (3.6.x): networks with pool use, devices by network ──
  // dhcp.subnets (GET /api/system: subnet, interface, pools) names the DHCP
  // networks; GET /api/interfaces gives them their names (LAN, IoT, ...).
  // Pool use = dynamic leases inside the pool ranges / pool size. Click a
  // network: the table lists only its devices; sorted by IP the table is
  // grouped under one header row per network.
  const dhn = { nets: null, at: 0, sel: localStorage.getItem("tw.dhcp.net") || "" };
  const DHN_COLORS = ["--h-violet", "--h-teal", "--h-pink", "--h-sky", "--h-slate", "--h-purple"];
  function dhnIp(ip) {
    const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip || "");
    return m ? (((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + +m[4]) : null;
  }
  function dhnCidr(c) {
    const [a, b] = String(c || "").split("/"), base = dhnIp(a), bits = +b;
    if (base == null || !(bits >= 0 && bits <= 32)) return null;
    const mask = bits ? (~0 << (32 - bits)) >>> 0 : 0;
    return { lo: (base & mask) >>> 0, hi: ((base & mask) | (~mask >>> 0)) >>> 0 };
  }
  async function dhnRefresh() {
    if (dhn.nets && Date.now() - dhn.at < 60000) return;
    dhn.at = Date.now();
    try {
      const [sys, ifs] = await Promise.all([fetchJSON("/api/system"), fetchJSON("/api/interfaces").catch(() => ({}))]);
      const named = (ifs.networks || []).map((n) => ({ n, r: dhnCidr(n.subnet) })).filter((x) => x.r);
      const subs = ((sys.dhcp || {}).subnets || []);
      const nets = subs.map((sb, i) => {
        const r = dhnCidr(sb.subnet);
        if (!r) return null;
        const nm = named.find((x) => x.r.lo === r.lo && x.r.hi === r.hi);
        const pools = (sb.pools || []).map((p) => {
          const [a, b] = String(p).split("-").map((x) => dhnIp(x.trim()));
          return a != null && b != null && b >= a ? { lo: a, hi: b } : null;
        }).filter(Boolean);
        return { id: "s" + r.lo, name: nm ? nm.n.name : (sb.lan ? "LAN" : sb.interface || sb.subnet), subnet: sb.subnet,
                 iface: sb.interface || "", r, pools, size: pools.reduce((a, p) => a + (p.hi - p.lo + 1), 0), color: DHN_COLORS[i % DHN_COLORS.length] };
      }).filter(Boolean);
      // networks without DHCP (VPN etc.): still a group for the table
      named.forEach((x) => {
        if (!nets.some((n) => n.r.lo === x.r.lo && n.r.hi === x.r.hi) && x.n.role !== "wan")
          nets.push({ id: "s" + x.r.lo, name: x.n.name || x.n.id, subnet: x.n.subnet, iface: x.n.device || "", r: x.r, pools: [], size: 0,
                      color: DHN_COLORS[nets.length % DHN_COLORS.length] });
      });
      dhn.nets = nets;
    } catch (_) { dhn.nets = dhn.nets || []; }
    render();
  }
  function dhnOf(l) {
    const v = dhnIp(l.ip);
    if (v == null) return l.ip ? { id: "v6", name: "IPv6 only", subnet: "", color: "--muted" } : { id: "none", name: "No current address", subnet: "", color: "--muted" };
    const n = (dhn.nets || []).find((x) => v >= x.r.lo && v <= x.r.hi);
    if (n) return n;
    const p = l.ip.split(".").slice(0, 3).join(".");
    return { id: "p" + p, name: p + ".x", subnet: p + ".0/24", color: "--muted" };
  }
  function dhnRender(merged) {
    const card = document.getElementById("dhn-card");
    if (!card) return;
    const nets = dhn.nets || [];
    card.hidden = !nets.length;
    if (!nets.length) return;
    const rows = nets.map((n) => {
      const inNet = merged.filter((l) => dhnOf(l).id === n.id);
      const dyn = n.pools.length ? state.leases.filter((l) => (l.state || 0) !== 2 && !l.static && (l.type || 0) === 0 &&
        n.pools.some((p) => { const v = dhnIp(l.ip); return v != null && v >= p.lo && v <= p.hi; })).length : 0;
      const online = inNet.filter((l) => l.online !== false && !(l.inventory && !l.online)).length;
      const pct = n.size ? (dyn / n.size) * 100 : 0;
      const tone = pct >= 90 ? "bad" : pct >= 75 ? "warn" : "ok";
      return `<li class="dhn-row${dhn.sel === n.id ? " on" : ""}" data-dhn="${esc(n.id)}" tabindex="0" role="button" aria-pressed="${dhn.sel === n.id}" style="--c:var(${n.color})"
          title="${esc(n.subnet)}${n.iface ? " on " + esc(n.iface) : ""} · click to list only these devices (click again for all)">
        <span class="dhn-name"><i></i><b>${esc(n.name)}</b><span class="muted mono">${esc(n.subnet)}</span></span>
        <span class="dhn-devs"><b>${online}</b> online<span class="muted"> · ${inNet.length} known</span></span>
        ${n.size ? `<span class="dhn-pool" data-tone="${tone}" title="${esc(`${dyn} of ${n.size} pool addresses leased (${n.pools.length} range${n.pools.length === 1 ? "" : "s"})`)}">
          <span class="dhn-bar" aria-hidden="true"><i style="width:${Math.max(dyn ? 1.5 : 0, pct).toFixed(1)}%"></i></span>
          <span class="dhn-pct"><b>${esc(String(dyn))}</b> / ${esc(String(n.size))} <span class="muted">pool · ${Math.round(pct)} %</span></span></span>`
          : '<span class="dhn-pool dhn-nopool muted">No DHCP pool (addresses set elsewhere)</span>'}
      </li>`;
    });
    const el = document.getElementById("dhn-list");
    el.innerHTML = rows.join("");
    if (!el.dataset.wired) {
      el.dataset.wired = "1";
      const go = (e) => {
        const li = e.target.closest("[data-dhn]");
        if (!li) return;
        dhn.sel = dhn.sel === li.dataset.dhn ? "" : li.dataset.dhn;
        try { localStorage.setItem("tw.dhcp.net", dhn.sel); } catch (_) { }
        render();
      };
      el.addEventListener("click", go);
      el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(e); } });
    }
  }

  function filterLeases(leases) {
    const q = state.filter.trim().toLowerCase();
    let out = state.flaggedOnly ? leases.filter(isFlagged) : leases;
    if (dhn.sel && dhn.nets) out = out.filter((l) => dhnOf(l).id === dhn.sel);
    if (!q) return out;
    return out.filter((l) => {
      const d = l.dev || {};
      return [l.hostname, l.ip, l.mac, l.vendor, d.name, d.type, d.zone_name, l.source,
        ...(d.ips || []), ...(d.ipv6 || [])].some((v) => v != null && String(v).toLowerCase().includes(q));
    });
  }

  function healthCell(l) {
    const d = l.dev;
    if (!d) return `<span class="muted">—</span>`;
    const h = d.health || "normal";
    const reason = d.reason || "";
    return `<div class="dev-health" title="${esc(reason || HEALTH_LABEL[h] || h)}">
        <span class="dot ${HEALTH_DOT[h] || "dot-off"}"></span>
        <span class="dev-health-text"><span class="dev-health-label">${esc(HEALTH_LABEL[h] || h)} ${quarantineBadge(d)}</span>${reason ? `<span class="dev-health-reason">${esc(reason)}</span>` : ""}</span>
      </div>`;
  }

  function shortBytes(n) {
    const s = formatBytes(n);
    return s.replace(/^(\d{2,})\.\d /, "$1 ");
  }

  function activityCell(l) {
    const a = l.dev && l.dev.activity;
    if (!a || !(a.bytes_in || a.bytes_out || a.conns)) return `<span class="muted">—</span>`;
    return `<div class="dev-activity" title="Today: ${esc(formatBytes(a.bytes_in))} received, ${esc(formatBytes(a.bytes_out))} sent, ${formatNumber(a.conns || 0)} connections">
        <span class="mono">↓${esc(shortBytes(a.bytes_in))} ↑${esc(shortBytes(a.bytes_out))}</span>
        <span class="dev-activity-sub">${formatNumber(a.destinations || 0)} dest.</span>
      </div>`;
  }

  function quarantineBadge(d) {
    if (!d || !d.quarantine) return "";
    const q = d.quarantine;
    const until = q.expires ? ` until ${new Date(q.expires * 1000).toLocaleString()}` : "";
    return `<span class="badge badge-err" title="${esc((q.mode === "isolate" ? "Isolated from the network" : "Internet blocked") + until)}">Quarantined</span>`;
  }

  function render() {
    const active = state.leases.filter((l) => (l.state || 0) !== 2);
    const merged = state.devAvail ? mergeDevices(active, state.devices) : active;
    let rows = filterLeases(sortLeases(merged));
    if (state.sortKey === "ip" && dhn.nets && dhn.nets.length) {
      // grouped by network: DHCP networks in config order, then the rest; IP order inside
      const rank = (l) => { const g = dhnOf(l); const i = dhn.nets.findIndex((n) => n.id === g.id);
        return i >= 0 ? i : g.id === "v6" ? 1e4 + 1 : g.id === "none" ? 1e4 + 2 : 1e4; };
      rows = rows.map((l, i) => [l, rank(l), i]).sort((a, b) => a[1] - b[1] || a[2] - b[2]).map((x) => x[0]);
    }
    if (els.devFlaggedWrap) els.devFlaggedWrap.hidden = !state.devAvail;

    els.total.textContent = active.length;
    els.dynamic.textContent = active.filter((l) => (l.type || 0) === 0 && !l.static).length;
    els.reserved.textContent = active.filter((l) => (l.type || 0) === 1).length;
    els.statStatic.textContent = active.filter((l) => l.static).length;
    els.count.textContent = rows.length ? `${rows.length} of ${merged.length} shown` : "";
    if (!dhn.nets) dhnRefresh();
    dhnRender(merged);
    if (dhn.sel && dhn.nets && !dhn.nets.some((n) => n.id === dhn.sel)) dhn.sel = "";
    const grouped = state.sortKey === "ip" && dhn.nets && dhn.nets.length;
    let lastNet = null;

    els.body.innerHTML = rows.map((l) => {
      let head = "";
      if (grouped) {
        const g = dhnOf(l);
        if (!lastNet || lastNet.id !== g.id) {
          const n = rows.filter((x) => dhnOf(x).id === g.id).length;
          head = `<tr class="dhn-group tw-group-row" style="--c:var(${g.color})"><td colspan="9"><i></i><b>${esc(g.name)}</b><span class="muted">${esc(g.subnet)}${g.subnet ? " · " : ""}${n} device${n === 1 ? "" : "s"}</span></td></tr>`;
        }
        lastNet = g;
      }
      const dotClass = (l.static || l.inventory) && l.online === false
        ? "dot-off"
        : (l.state || 0) === 1 ? "dot-warn" : "dot-ok";
      const osInfo = OS_ICONS[l.os];
      const osIcon = osInfo
        ? `<span class="os-badge os-badge-${esc(l.os)}" title="${esc([osInfo.label, l.os_detail, l.vendor].filter(Boolean).join(" · "))}" style="--os-color:${esc(osInfo.color)}">${osInfo.svg}</span>`
        : `<span class="os-badge os-badge-unknown" style="--os-color:#8b949e">${OS_ICONS.other.svg}</span>`;
      const vendor = l.vendor ? `<div class="client-vendor">${esc(l.vendor)}</div>` : "";
      const typeBadge = l.inventory
        ? `<span class="badge badge-static" title="${l.online ? "Seen by device monitoring; no DHCP lease" : esc(`Offline — no DHCP lease; last seen ${formatDateTime(l.last_seen)}`)}">${esc(l.source)}</span>`
        : l.static
        ? `<span class="badge badge-static">Static</span>`
        : `<span class="badge">${esc(TYPE_LABEL[l.type] || "Unknown")}</span>`;
      let actions;
      if (l.inventory) {
        actions = `<span class="badge ${l.online ? "badge-ok" : "badge-static"}">${l.online ? "Online" : "Offline"}</span>`;
        if (!l.online && state.role === "admin" && l.dev) {
          actions += ` ${actBtn("delete", `Forget ${l.hostname || l.ip || l.mac}`, `data-dev-id="${esc(l.dev.id)}" data-name="${esc(l.hostname || l.ip || l.mac || "")}"`, "forget-btn act-danger")}`;
        }
      } else if (l.static) {
        actions = `<span class="badge badge-static">${l.online === false ? "Offline" : "Static"}</span>`;
      } else if (state.role !== "admin") {
        actions = `<span class="badge ${l.banned ? "badge-err" : "badge-ok"}">${l.banned ? "Banned" : "Active"}</span>`;
      } else {
        actions = `<span class="badge ${l.banned ? "badge-err" : "badge-ok"}">${l.banned ? "Banned" : "Active"}</span>
           ${l.banned
             ? actBtn("active", `Unban ${l.hostname || l.ip}`, `data-ip="${esc(l.ip)}" data-hostname="${esc(l.hostname || "")}" data-mac="${esc(l.mac || "")}"`, "unban-btn")
             : actBtn("ban", `Ban ${l.hostname || l.ip}`, `data-ip="${esc(l.ip)}" data-hostname="${esc(l.hostname || "")}" data-mac="${esc(l.mac || "")}"`, "ban-btn act-danger")}`;
      }
      const rem = Number(l.remaining);
      let leaseCls = "";
      if (!l.static && !l.inventory && l.remaining != null && Number.isFinite(rem)) {
        if (rem <= 0) leaseCls = " lease-expired";
        else if (rem < 120) leaseCls = " lease-critical";
        else if (rem < 900) leaseCls = " lease-soon";
      }
      const devAttr = l.dev ? ` data-dev="${esc(l.dev.id)}" tabindex="0"` : "";
      const offline = (l.online === false && (l.static || l.inventory));
      return head + `<tr class="client-row${l.banned ? " client-banned" : ""}${offline ? " client-offline" : ""}${l.dev ? " dev-row" : ""}"${devAttr}>
        <td>
          <div class="client-host-cell">
            <span class="dot ${dotClass}"></span>
            ${osIcon}
            <div class="client-host-info">
              <span class="client-hostname">${esc(l.hostname || "(no hostname)")}</span>
              ${vendor}
            </div>
          </div>
        </td>
        <td class="mono">${esc(l.ip)}</td>
        <td class="mono">${esc(l.mac || "—")}</td>
        <td>${typeBadge}</td>
        <td class="lease-cell${leaseCls}" title="${l.inventory ? "No DHCP lease" : l.static ? "Static reservation" : esc(formatDateTime(l.expires))}">${l.inventory ? "—" : l.static ? "Static" : formatDuration(l.remaining)}</td>
        <td title="${l.static && l.online === false ? "No current lease" : esc(formatDateTime(l.last_seen))}">${l.static && l.online === false ? "Offline" : formatRelative(l.last_seen)}</td>
        <td>${healthCell(l)}</td>
        <td>${activityCell(l)}</td>
        <td>${actions}</td>
      </tr>`;
    }).join("");

    els.empty.hidden = rows.length > 0;
    updateSortIndicators();
  }

  function updateSortIndicators() {
    document.querySelectorAll("th.sortable").forEach((th) => {
      th.classList.remove("sorting-asc", "sorting-desc");
      if (th.dataset.sort === state.sortKey) {
        th.classList.add(state.sortDir === 1 ? "sorting-asc" : "sorting-desc");
      }
    });
  }

  async function fetchJSON(url, opts = {}) {
    const res = await fetch(url, { cache: "no-store", ...opts });
    if (res.status === 401) handleSessionExpired();
    if (!res.ok) {
      // A 4xx that carries the server's {"error": "..."} explains itself (the
      // reservation dialogs used to show a bare "HTTP 400"). 401 and 404 keep
      // the "HTTP <status>" text some callers test for.
      let msg = `HTTP ${res.status}`;
      if (res.status >= 400 && res.status < 500 && res.status !== 401 && res.status !== 404) {
        try {
          const d = await res.json();
          if (d && typeof d.error === "string" && d.error.trim()) msg = d.error.trim().slice(0, 500);
        } catch (e) { /* not JSON: keep the status */ }
      }
      const err = new Error(msg);
      err.status = res.status;
      throw err;
    }
    state.lastOk = Date.now();
    return res.json();
  }

  // ---- Session idle nudge (matches SESSION_IDLE_TIMEOUT server-side) ----
  const SESSION_IDLE_MS = 2 * 3600 * 1000;
  const SESSION_WARN_MS = 15 * 60 * 1000;
  function checkSessionIdle() {
    if (!state.authed || state.idleWarn || document.hidden) return;
    if (Date.now() - (state.lastOk || Date.now()) < SESSION_IDLE_MS - SESSION_WARN_MS) return;
    state.idleWarn = true;
    els.banner.textContent = "Session idle — expiring soon. Click anywhere to stay signed in.";
    els.banner.hidden = false;
  }
  async function pokeSession() {
    if (!state.idleWarn) return;
    try {
      const r = await fetch("/api/auth/session", { cache: "no-store" });
      if (r.ok) {
        state.lastOk = Date.now();
        state.idleWarn = false;
        els.banner.hidden = true;
      }
    } catch (e) { /* next poll shows login gate if truly expired */ }
  }
  ["pointerdown", "keydown"].forEach((ev) => document.addEventListener(ev, pokeSession, { passive: true }));
  setInterval(checkSessionIdle, 60000);

  function showBanner(show, msg) {
    els.banner.hidden = !show;
    if (show) {
      els.banner.textContent = "Dashboard API error: " + (msg || "unknown error");
    }
  }

  // ---- Core service health banner -----------------------------------------
  // Polls the systemd service list (same endpoint as System → Services)
  // and raises a red banner whenever any core gateway service is not
  // active, so a dead unbound/crowdsec/nginx is visible from any view
  // instead of requiring manual systemctl guesswork.
  const CORE_SERVICES = [
    ["nginx.service", "nginx"],
    ["unbound.service", "unbound (DNS)"],
    ["kea-dhcp4-server.service", "DHCP (kea)"],
    ["suricata.service", "suricata (IDS)"],
    ["crowdsec.service", "crowdsec"],
    ["crowdsec-firewall-bouncer.service", "firewall bouncer"],
    ["tuxwall.service", "dashboard API"],
    // NOTE: tuxwall-collector.service and php8.5-fpm.service are
    // maintainer-only (tuxwall.org infrastructure and PHP pages) and do
    // NOT ship in the package. They must not appear here or every clean
    // install shows a permanent "CORE SERVICE DOWN" banner.
    ["wg-quick@wg0.service", "wireguard"],
    ["ufw.service", "ufw firewall"],
  ];
  const svcBannerEl = document.getElementById("svc-banner");
  let lastSvcDown = null;
  async function checkCoreServices() {
    if (!state.authed || document.hidden) return;
    try {
      const d = await fetchJSON("/api/system/services");
      if (window._tuxwallSetReachable) window._tuxwallSetReachable(true);
      const byUnit = new Map((d.services || []).map(s => [s.unit, s]));
      const down = CORE_SERVICES.filter(([unit]) => {
        const s = byUnit.get(unit);
        return !s || s.active !== "active";
      });
      const names = down.map(([, label]) => label).join(", ");
      // Known-conflict services (backend KNOWN_CONFLICT_SERVICES): things
      // that must NOT run on a gateway - e.g. systemd-resolved binds ::1:53
      // and breaks LAN IPv6 DNS against unbound. The backend sends each
      // with a reason and the fix.
      const warnings = (d.conflicts || []).map(
        c => "WARNING: " + c.label + " is running — " + c.warning);
      const msgs = [];
      if (down.length)
        msgs.push("CORE SERVICE DOWN: " + names + " — check System → Services");
      msgs.push(...warnings);
      if (msgs.length) {
        svcBannerEl.hidden = false;
        svcBannerEl.textContent = msgs.join("  |  ");
      } else {
        svcBannerEl.hidden = true;
      }
      if (names && names !== lastSvcDown) console.warn("core services down:", names);
      lastSvcDown = names;
    } catch (_) {
      if (window._tuxwallSetReachable) window._tuxwallSetReachable(false);
    }
  }
  setInterval(checkCoreServices, 30000);
  checkCoreServices();

  async function refreshDevices() {
    try {
      const d = await fetchJSON("/api/devices");
      state.devAvail = !!(d && d.ok && d.available);
      state.devices = state.devAvail ? (d.devices || []) : [];
    } catch (_) {
      state.devAvail = false;
      state.devices = [];
    }
  }

  async function refresh() {
    const devP = state.authed ? refreshDevices() : Promise.resolve();
    try {
      const data = await fetchJSON("/api/leases");
      if (!data.ok) throw new Error(data.error || "Kea returned an error");
      state.leases = data.leases || [];
      state.lastUpdate = new Date();
      showBanner(false);
    } catch (err) {
      showBanner(true, err.message);
    }
    await devP;
    render();
    if (els.updated) {
      els.updated.textContent = state.lastUpdate
        ? `Updated ${state.lastUpdate.toLocaleTimeString()}`
        : "";
    }
    // Also refresh reservations table if it's visible
    if (document.getElementById("reservations-card") &&
        !document.getElementById("reservations-card").closest(".view[hidden]")) {
      refreshReservations();
    }
  }

  // ── DHCP Reservations module ───────────────────────────────────────────────

  async function refreshReservations() {
    try {
      const data = await fetchJSON("/api/reservations");
      if (!data.ok) throw new Error(data.error);
      renderReservations(data.reservations || []);
    } catch (err) {
      document.getElementById("res-body").innerHTML =
        `<tr><td colspan="6" class="empty empty-sm">Error: ${esc(err.message)}</td></tr>`;
    }
  }

  function renderReservations(reservations) {
    const tbody = document.getElementById("res-body");
    if (!reservations.length) {
      tbody.innerHTML = `<tr><td colspan="6" class="empty empty-sm">No static reservations configured</td></tr>`;
      return;
    }

    // Sort by IP numerically
    reservations.sort((a, b) => {
      const toNum = ip => ip.split(".").reduce((acc, o) => (acc << 8) + parseInt(o), 0);
      return toNum(a.ip) - toNum(b.ip);
    });

    tbody.innerHTML = reservations.map(r => {
      const onlineDot = r.online
        ? `<span class="dmz-dot dmz-dot-green" title="Online"></span>`
        : `<span class="dmz-dot dmz-dot-grey"  title="Offline / no ARP"></span>`;
      return `<tr>
        <td>${r.hostname ? `<span class="client-hostname">${esc(r.hostname)}</span>` : '<span class="muted">—</span>'}</td>
        <td class="mono">${esc(r.ip)}</td>
        <td class="mono">${esc(r.mac)}</td>
        <td class="muted" style="font-size:0.8rem">${esc(r.subnet)}</td>
        <td style="text-align:center">${onlineDot}</td>
        <td>
          ${actBtn("edit", "Edit reservation", `data-id="${esc(r.id)}" data-ip="${esc(r.ip)}" data-mac="${esc(r.mac)}" data-hostname="${esc(r.hostname)}"`, "res-edit-btn")}
          ${actBtn("delete", "Delete reservation", `data-id="${esc(r.id)}" data-ip="${esc(r.ip)}"`, "res-del-btn")}
        </td>
      </tr>`;
    }).join("");

    // Edit buttons
    document.querySelectorAll(".res-edit-btn").forEach(btn => {
      btn.addEventListener("click", () => {
        document.getElementById("res-edit-id").value       = btn.dataset.id;
        document.getElementById("res-edit-ip").value       = btn.dataset.ip;
        document.getElementById("res-edit-mac").value      = btn.dataset.mac;
        document.getElementById("res-edit-hostname").value = btn.dataset.hostname;
        document.getElementById("res-edit-title").textContent = `Edit — ${btn.dataset.ip}`;
        document.getElementById("res-edit-hint").textContent  = "";
        document.getElementById("res-edit-modal").hidden = false;
      });
    });

    // Delete buttons
    document.querySelectorAll(".res-del-btn").forEach(btn => {
      btn.addEventListener("click", async () => {
        if (!(await window.twConfirm(`Delete reservation for ${btn.dataset.ip}?\nThe device will fall back to a dynamic lease.`))) return;
        btn.disabled = true;
        try {
          const r = await fetchJSON("/api/reservations/delete", {
            method: "POST", body: JSON.stringify({ id: btn.dataset.id })
          });
          if (!r.ok) throw new Error(r.error || "Failed");
          renderReservations(r.reservations || []);
        } catch (err) {
          window.twAlert("Error: " + err.message);
          btn.disabled = false;
        }
      });
    });
  }

  // ── OPNsense-style sub-tabs ─────────────────────────────────────────
  function setDhcpTab(pane) {
    document.querySelectorAll("#dhcp-subtabs .fw-subtab").forEach((b) =>
      b.classList.toggle("active", b.dataset.dhcpPane === pane));
    document.querySelectorAll("#view-clients .fw-pane[data-dhcp-pane]").forEach((p) => {
      p.hidden = p.dataset.dhcpPane !== pane;
    });
    // DHCP pools per interface (moved here from System in 3.3.7)
    if (pane === "pools") refreshPools();
  }
  // #clients/<pane> deep links (#system/dhcp, the old pools location, lands here too)
  function openClientsPane(pane) {
    switchView("clients");
    if (history.replaceState) history.replaceState(null, "", "#clients");
    setTimeout(() => {
      const tab = document.querySelector(`#dhcp-subtabs .fw-subtab[data-dhcp-pane="${pane}"]`);
      if (tab) tab.click();
    }, 0);
  }
  document.querySelectorAll("#dhcp-subtabs .fw-subtab").forEach((btn) => {
    btn.addEventListener("click", () => setDhcpTab(btn.dataset.dhcpPane));
  });

  // Add reservation
  document.getElementById("res-add-btn").addEventListener("click", async () => {
    const btn      = document.getElementById("res-add-btn");
    const hint     = document.getElementById("res-hint");
    const mac      = document.getElementById("res-mac").value.trim();
    const ip       = document.getElementById("res-ip").value.trim();
    const hostname = document.getElementById("res-hostname").value.trim();

    hint.textContent = "";
    if (!mac || !ip) { hint.textContent = "MAC and IP are required."; return; }

    btn.disabled = true;
    hint.textContent = "Adding…";
    try {
      const r = await fetchJSON("/api/reservations/add", {
        method: "POST", body: JSON.stringify({ mac, ip, hostname })
      });
      if (!r.ok) throw new Error(r.error || "Failed");
      document.getElementById("res-mac").value      = "";
      document.getElementById("res-ip").value       = "";
      document.getElementById("res-hostname").value = "";
      hint.textContent = `✓ Reserved ${ip}${r.mac ? ` for ${r.mac}` : ""}`;
      renderReservations(r.reservations || []);
      render(); // refresh leases table to reflect static badge
    } catch (err) {
      hint.textContent = "Error: " + err.message;
    } finally {
      btn.disabled = false;
    }
  });

  // Edit modal save / close
  document.getElementById("res-edit-save").addEventListener("click", async () => {
    const btn      = document.getElementById("res-edit-save");
    const hint     = document.getElementById("res-edit-hint");
    const id       = document.getElementById("res-edit-id").value;
    const mac      = document.getElementById("res-edit-mac").value.trim();
    const hostname = document.getElementById("res-edit-hostname").value.trim();

    hint.textContent = "";
    btn.disabled = true;
    hint.textContent = "Saving…";
    try {
      const r = await fetchJSON("/api/reservations/edit", {
        method: "POST", body: JSON.stringify({ id, mac, hostname })
      });
      if (!r.ok) throw new Error(r.error || "Failed");
      document.getElementById("res-edit-modal").hidden = true;
      renderReservations(r.reservations || []);
    } catch (err) {
      hint.textContent = "Error: " + err.message;
      btn.disabled = false;
    }
  });

  ["res-edit-close", "res-edit-cancel"].forEach(id => {
    document.getElementById(id).addEventListener("click", () => {
      document.getElementById("res-edit-modal").hidden = true;
    });
  });

  // Auto-fill MAC from leases table when a client row is clicked
  // Prefill the reservation form (Static tab) with a client's IP + MAC
  function reserveFill(ip, mac) {
    if (!ip || !mac || mac === "—" || ip.includes(":")) return false;
    const macIn = document.getElementById("res-mac");
    const ipIn  = document.getElementById("res-ip");
    macIn.value = mac;
    ipIn.value  = ip;
    setDhcpTab("static");
    document.getElementById("reservations-card").scrollIntoView({ behavior: "smooth", block: "start" });
    macIn.focus();
    return true;
  }

  // Row click: the device panel (admins, device monitoring on); otherwise
  // the old shortcut - prefill an empty reservation form with the row
  document.getElementById("leases-body").addEventListener("click", e => {
    const row = e.target.closest("tr.client-row");
    if (!row || e.target.closest("button, a, input")) return;
    if (row.dataset.dev && state.role === "admin" && window.twDevices) {
      window.twDevices.open(row.dataset.dev);
      return;
    }
    const ip  = row.querySelector("td:nth-child(2)")?.textContent?.trim() || "";
    const mac = row.querySelector("td:nth-child(3)")?.textContent?.trim() || "";
    const macIn = document.getElementById("res-mac");
    const ipIn  = document.getElementById("res-ip");
    if (!macIn.value && !ipIn.value) reserveFill(ip, mac);
  });
  document.getElementById("leases-body").addEventListener("keydown", e => {
    if (e.key !== "Enter" && e.key !== " ") return;
    const row = e.target.closest("tr.dev-row");
    if (!row || e.target !== row || state.role !== "admin" || !window.twDevices) return;
    e.preventDefault();
    window.twDevices.open(row.dataset.dev);
  });
  if (els.devFlaggedOnly) {
    els.devFlaggedOnly.addEventListener("change", () => {
      state.flaggedOnly = !!els.devFlaggedOnly.checked;
      render();
    });
  }
  window.twClients = {
    refresh: () => refresh(),
    reserveFill,
    openDevice(id) {
      switchView("clients");
      if (history.replaceState) history.replaceState(null, "", "#clients");
      if (window.twDevices) window.twDevices.open(id);
    },
    showFlagged(on) {
      state.flaggedOnly = !!on;
      if (els.devFlaggedOnly) els.devFlaggedOnly.checked = !!on;
      setDhcpTab("dynamic");
      switchView("clients");
      if (history.replaceState) history.replaceState(null, "", "#clients");
      render();
    },
    // Security > Local "New (24 h)": every device, newest first
    showNewest() {
      state.flaggedOnly = false;
      if (els.devFlaggedOnly) els.devFlaggedOnly.checked = false;
      state.sortKey = "first_seen";
      state.sortDir = -1;
      setDhcpTab("dynamic");
      switchView("clients");
      if (history.replaceState) history.replaceState(null, "", "#clients");
      render();
    },
    // Bandwidth > Top Downloaders without the device panel: the Clients list filtered to one device
    filter(q) {
      state.flaggedOnly = false;
      if (els.devFlaggedOnly) els.devFlaggedOnly.checked = false;
      state.filter = String(q || "");
      if (els.search) els.search.value = state.filter;
      setDhcpTab("dynamic");
      switchView("clients");
      if (history.replaceState) history.replaceState(null, "", "#clients");
      render();
    },
  };

  // Load reservations when clients view is first shown
  refreshReservations();

  // ── end DHCP Reservations module ───────────────────────────────────────────

  function renderDns(d) {
    if (!d.ok) {
      showBanner(true, d.error || "DNS stats unavailable");
      return;
    }
    const t = d.totals || {};
    els.dnsQueries.textContent = formatNumber(t.queries);
    els.dnsHitrate.textContent = ((t.hitrate || 0) * 100).toFixed(1) + "%";
    els.dnsMisses.textContent = formatNumber(t.cachemiss);
    els.dnsRecur.textContent = (t.avg_recursion_ms || 0) + " ms";
    els.dnsTcp.textContent = formatNumber(t.tcp);
    els.dnsUdp.textContent = formatNumber(t.udp);
    els.dnsUnwanted.textContent = formatNumber(t.unwanted);
    els.dnsUptime.textContent = formatUptime(d.uptime);
    els.dnsVersion.textContent = d.version ? "Unbound " + d.version : "";

    // Query types / response codes: compact bar lists. Types are a plain
    // magnitude (one neutral colour); codes carry meaning: NOERROR green,
    // errors red, NXDOMAIN neutral (it includes blocked domains).
    const share = (n, total) => {
      const pct = (n / total) * 100;
      return pct >= 10 ? pct.toFixed(0) : pct >= 1 ? pct.toFixed(1) : pct > 0 ? "<1" : "0";
    };
    const barRow = (label, n, total, lead, tone, hint) => `<li class="bla-row dns-bar-row" data-tone="${tone}"${hint ? ` title="${esc(hint)}"` : ""}>
        <span class="bla-name dns-bar-name">${esc(label)}</span>
        <span class="bla-bar" aria-hidden="true"><i style="width:${Math.max(n ? 1.5 : 0, (n / lead) * 100).toFixed(1)}%"></i></span>
        <span class="bla-num"><b>${esc(formatNumber(n))}</b><span class="muted">${share(n, total)} %</span></span>
      </li>`;
    const qt = (d.qtypes || []).filter((q) => q.count > 0);
    const qTotal = qt.reduce((sum, q) => sum + q.count, 0) || 1;
    const qShown = qt.slice(0, 6), qRest = qt.slice(6).reduce((a, q) => a + q.count, 0);
    els.dnsQtypesBody.innerHTML = qt.length
      ? qShown.map((q) => barRow(q.label, q.count, qTotal, qShown[0].count || 1, "neutral", DNS_QTYPE_HINT[q.label])).join("") +
        (qRest ? barRow("other", qRest, qTotal, qShown[0].count || 1, "neutral", qt.slice(6).map((q) => q.label + " " + formatNumber(q.count)).join(", ")) : "")
      : '<li class="bla-empty empty empty-sm">No queries counted since the resolver last started.</li>';
    document.getElementById("dns-qtypes-note").textContent = qt.length ? "A = IPv4 address, AAAA = IPv6 address, HTTPS = connection hints for websites" : "";

    const RCODE_TONE = { NOERROR: "good", NXDOMAIN: "neutral", nodata: "neutral", SERVFAIL: "bad", FORMERR: "bad", NOTIMPL: "bad", REFUSED: "bad" };
    const RCODE_HINT = {
      NOERROR: "Answered normally", NXDOMAIN: "Name does not exist: includes every domain your blocklists block",
      nodata: "The name exists but has no record of the asked type (common for AAAA)", SERVFAIL: "The resolver could not get an answer (upstream or DNSSEC trouble)",
      REFUSED: "The resolver refused to answer", FORMERR: "Malformed query", NOTIMPL: "Query type not supported",
    };
    const rc = d.rcodes || [];
    const rTotal = rc.reduce((sum, r) => sum + (r.count || 0), 0) || 1;
    const rOn = rc.filter((r) => r.count > 0), rZero = rc.filter((r) => !r.count && RCODE_TONE[r.label] === "bad");
    const rLead = rOn.length ? Math.max(...rOn.map((r) => r.count)) : 1;
    els.dnsRcodesBody.innerHTML = rOn.length
      ? rOn.map((r) => barRow(r.label, r.count, rTotal, rLead, RCODE_TONE[r.label] || "neutral", RCODE_HINT[r.label])).join("")
      : '<li class="bla-empty empty empty-sm">No answers counted since the resolver last started.</li>';
    document.getElementById("dns-rcodes-note").textContent = rZero.length ? `No errors: ${rZero.map((r) => r.label).join(", ")} are all 0.` : "";

    const c = d.caches || {};
    els.dnsRrsetCount.textContent = formatNumber(c.rrset_count);
    els.dnsMsgCount.textContent = formatNumber(c.msg_count);
    els.dnsKeyCount.textContent = formatNumber(c.key_count);
    // Unbound only reports cache byte sizes with extended stats; show a dash
    // instead of a misleading "0 B" when it isn't available.
    const cacheSize = (el, bytes) => {
      if (!el) return;
      el.textContent = bytes > 0 ? formatBytes(bytes) : "—";
      el.title = bytes > 0 ? "" : "Not reported by this Unbound build";
    };
    cacheSize(els.dnsRrsetSize, c.rrset_size);
    cacheSize(els.dnsMsgSize, c.msg_size);

    // Cache composition (entry counts, not bytes) keeps the Cache card balanced
    // and shows at a glance which cache dominates.
    const mix = document.getElementById("dns-mix-bar");
    const mixLegend = document.getElementById("dns-mix-legend");
    const mixTotal = document.getElementById("dns-mix-total");
    if (mix) {
      const parts = [
        { k: "rrset", label: "RRset", n: c.rrset_count || 0 },
        { k: "msg", label: "Messages", n: c.msg_count || 0 },
        { k: "key", label: "Keys", n: c.key_count || 0 },
      ];
      const total = parts.reduce((sum, p) => sum + p.n, 0);
      mix.querySelectorAll("i").forEach((seg) => {
        const p = parts.find((x) => x.k === seg.dataset.k);
        seg.style.width = total ? `${(p.n / total) * 100}%` : "0%";
        seg.title = `${p.label}: ${formatNumber(p.n)} entr${p.n === 1 ? "y" : "ies"}`;
      });
      if (mixTotal) mixTotal.textContent = `${formatNumber(total)} entries`;
      if (mixLegend) {
        mixLegend.innerHTML = parts.map((p) =>
          `<span class="dns-mix-key" data-k="${p.k}"><i></i>${p.label} <b>${formatNumber(p.n)}</b></span>`).join("");
      }
    }
  }

  const DNS_QTYPE_HINT = {
    A: "IPv4 address lookups", AAAA: "IPv6 address lookups", PTR: "Reverse lookups (address -> name)",
    HTTPS: "Connection hints for websites (HTTP/3, encrypted hello)", TXT: "Text records (mail checks, verification)",
    SRV: "Service locations", SOA: "Zone information", NS: "Name server lookups", MX: "Mail servers",
  };

  // ── DNS > Stats: queries over time (3.6.x) ───────────────────────────────
  // From the Router Insights history (GET /api/insights/history?range=1h|6h|24h,
  // one row per minute, averaged per 5 min for 24 h): queries per minute, and
  // the share answered from cache (green) / failed with SERVFAIL (red) / not
  // found (NXDOMAIN, incl. blocked; neutral). One range control for both charts.
  const DNS_RANGES = {
    "1h": { sub: "Last hour · per minute", ttl: 30000 },
    "6h": { sub: "Last 6 hours · per minute", ttl: 60000 },
    "24h": { sub: "Last 24 hours · 5 min averages", ttl: 120000 },
  };
  const dnsT = { range: DNS_RANGES[localStorage.getItem("tw.dns.range")] ? localStorage.getItem("tw.dns.range") : "1h",
                 cache: {}, q: null, h: null, view: null, hidden: new Set(), lkey: "" };
  const DNS_H_KEYS = [
    { id: "hit", label: "From cache", color: "--green", hint: "Answered straight from the router's cache (fast)" },
    { id: "blk", label: "Not found", color: "--muted", hint: "NXDOMAIN: names that don't exist, including blocked domains", dash: [4, 3] },
    { id: "sf", label: "Failed", color: "--red", hint: "SERVFAIL: the resolver could not get an answer" },
  ];

  function dnsTimeInit() {
    const qh = document.getElementById("dns-q-graph");
    if (!qh || dnsT.q || !window.TWChart) return !!dnsT.q;
    dnsT.q = TWChart.create(qh, { kind: "area", label: "DNS queries per minute", empty: "No DNS history yet: the router samples once a minute.",
      yFormat: TWChart.fmt.count, tip: (i) => dnsTimeTip(i, false), describe: (i) => dnsTimeTip(i, true) });
    dnsT.h = TWChart.create(document.getElementById("dns-h-graph"), { kind: "area", label: "Share of queries answered from cache, not found and failed",
      empty: "No DNS history yet: the router samples once a minute.", yFormat: (v) => Math.round(v) + "%",
      tip: (i) => dnsTimeTip(i, false), describe: (i) => dnsTimeTip(i, true) });
    qh.twChart = dnsT.q;
    const seg = document.getElementById("dns-range");
    seg.addEventListener("click", (e) => {
      const b = e.target.closest(".seg-btn[data-range]");
      if (b && b.dataset.range !== dnsT.range) dnsTimeSetRange(b.dataset.range);
    });
    seg.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const ids = Object.keys(DNS_RANGES);
      const i = (ids.indexOf(dnsT.range) + (e.key === "ArrowRight" ? 1 : ids.length - 1)) % ids.length;
      e.preventDefault(); dnsTimeSetRange(ids[i]); seg.querySelector(`[data-range="${ids[i]}"]`).focus();
    });
    dnsTimeChrome();
    return true;
  }
  function dnsTimeSetRange(r) {
    dnsT.range = r;
    try { localStorage.setItem("tw.dns.range", r); } catch (_) { }
    dnsTimeChrome();
    if (dnsT.cache[r]) dnsTimeRender(dnsT.cache[r].data);
    dnsTimeRefresh(true);
  }
  function dnsTimeChrome() {
    document.querySelectorAll("#dns-range .seg-btn").forEach((b) => {
      const on = b.dataset.range === dnsT.range;
      b.classList.toggle("active", on); b.setAttribute("aria-checked", on ? "true" : "false"); b.tabIndex = on ? 0 : -1;
    });
    document.getElementById("dns-time-sub").textContent = DNS_RANGES[dnsT.range].sub;
  }
  async function dnsTimeRefresh(force) {
    if (!dnsTimeInit()) return;
    const r = dnsT.range, c = dnsT.cache[r];
    if (!force && c && Date.now() - c.at < DNS_RANGES[r].ttl) return;
    try {
      const d = await fetchJSON("/api/insights/history?range=" + encodeURIComponent(r));
      if (d && d.ok) { dnsT.cache[r] = { at: Date.now(), data: d }; if (dnsT.range === r) dnsTimeRender(d); }
    } catch (_) { /* keep the last chart */ }
  }
  function dnsTimeRender(d) {
    const keys = d.keys || [], pts = d.points || [];
    const col = (k) => keys.indexOf(k) + 1;
    const rows = pts.filter((p) => p[col("qpm")] != null);
    const t = rows.map((p) => p[0]), dur = rows.map(() => d.step);
    const x1 = d.now, x0 = x1 - ({ "1h": 3600, "6h": 21600, "24h": 86400 }[d.range] || 3600);
    const qpm = rows.map((p) => p[col("qpm")] || 0);
    dnsT.view = { t, step: d.step, rows, col };
    dnsT.q.setData(rows.length ? { x0, x1, series: [{ id: "qpm", label: "Queries per minute", color: "--accent", t, dur, top: qpm }] } : null);
    const series = DNS_H_KEYS.map((k) => ({ id: k.id, label: k.label, color: k.color, line: k.id !== "hit", dash: k.dash, t, dur,
      top: rows.map((p) => p[col(k.id)] == null ? 0 : p[col(k.id)]) }));
    dnsT.h.setData(rows.length ? { x0, x1, series } : null);
    const lg = document.getElementById("dns-h-legend");
    const avg = (k) => { const v = rows.map((p) => p[col(k)]).filter((x) => x != null); return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null; };
    const lkey = DNS_H_KEYS.map((k) => { const a = avg(k.id); return a == null ? "-" : a.toFixed(1); }).join("|");
    if (lkey !== dnsT.lkey) {
      dnsT.lkey = lkey;
      TWChart.legend(lg, DNS_H_KEYS.map((k) => { const a = avg(k.id); return {
        id: k.id, label: k.label, color: k.color, on: !dnsT.hidden.has(k.id), title: k.hint,
        extra: a == null ? "" : `<b>${esc(a.toFixed(k.id === "sf" ? 2 : 1))}%</b>` }; }), (id, on) => {
        if (on) dnsT.hidden.delete(id); else dnsT.hidden.add(id);
        dnsT.h.setHidden(id, !on);
      });
    }
    const strip = document.getElementById("dns-time-strip");
    if (!rows.length) { strip.innerHTML = "<span>No DNS history yet. The router samples the resolver once a minute; the charts fill in by themselves.</span>"; return; }
    const tot = qpm.reduce((a, b) => a + b, 0) * (d.step / 60);
    const peak = Math.max(...qpm), pi = qpm.indexOf(peak);
    const hit = avg("hit");
    strip.innerHTML = `<span>about <b>${esc(formatNumber(tot))}</b> queries</span>` +
      `<span>average <b>${esc(formatNumber(tot / Math.max(1, rows.length * d.step / 60)))}</b> / min</span>` +
      `<span>busiest <b>${esc(formatNumber(peak))}</b> / min at ${esc(TWChart.fmt.clock(t[pi]))}</span>` +
      (hit != null ? `<span><b>${esc(hit.toFixed(0))} %</b> answered from cache</span>` : "") +
      (d.oldest && d.oldest > x0 + d.step ? `<span class="twc-strip-note">History since ${esc(TWChart.fmt.clock(d.oldest))}: the router keeps 24 hours.</span>` : "");
    // tile sparklines: queries per minute and cache hit rate (24 h history only: no "vs yesterday")
    const tail = (arr) => arr.slice(-60);
    twTileTrend("dns-queries", { values: tail(qpm), hint: "Queries per minute, " + DNS_RANGES[d.range].sub.toLowerCase() });
    twTileTrend("dns-hitrate", { values: tail(rows.map((p) => p[col("hit")] || 0)), hint: "Cache hit rate, " + DNS_RANGES[d.range].sub.toLowerCase() });
  }
  function dnsTimeTip(i, plain) {
    const v = dnsT.view;
    if (!v || i < 0 || i >= v.t.length) return "";
    const p = v.rows[i], c = v.col, when = TWChart.fmt.span(v.t[i], v.step);
    const f = (k, dp) => (p[c(k)] == null ? "—" : Number(p[c(k)]).toFixed(dp) + "%");
    if (plain) return `${when}: ${formatNumber(p[c("qpm")])} queries per minute, ${f("hit", 0)} from cache, ${f("blk", 1)} not found, ${f("sf", 2)} failed`;
    return `<div class="twc-tip-h">${esc(when)}</div><div class="twc-tip-total"><b>${esc(formatNumber(p[c("qpm")]))}</b> queries / min</div>` +
      DNS_H_KEYS.map((k) => `<div class="twc-tip-row"><i style="--c:var(${k.color})"></i><span>${esc(k.label)}</span><b>${esc(f(k.id, k.id === "sf" ? 2 : 1))}</b></div>`).join("");
  }

  async function refreshDns() {
    dnsTimeRefresh(false);
    try {
      const data = await fetchJSON("/api/dns");
      renderDns(data);
    } catch (err) {
      showBanner(true, "DNS stats error: " + err.message);
    }
  }

  function resetDomainForm() {
    state.domEditId = null;
    state.domEditSource = null;
    els.dmDomain.value = "";
    els.dmIp.value = "";
    els.dmPort.value = "";
    els.dmNote.value = "";
    els.dmAdd.textContent = "Add Domain";
    els.dmCancel.hidden = true;
    els.dmHint.textContent = "";
  }

  function renderDomains(d) {
    if (!d.ok) {
      showBanner(true, d.error || "Domains data unavailable");
      return;
    }
    const domains = d.domains || [];
    state.domains = domains;
    els.dmCount.textContent = formatNumber(domains.length);
    els.dmPorts.textContent = formatNumber(domains.filter((x) => x.port).length);
    els.dmStatus.textContent = "OK";

    els.dmBody.innerHTML = domains.map((x) => {
      const target = "http://" + x.domain + (x.port ? ":" + x.port : "");
      const managed = x.managed !== false;
      const srcName = (x.source_file || "").split("/").pop();
      const srcIcon = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10l-7-7Z"/><path d="M13 3v7h7"/></svg>`;
      const srcChip = `<span class="dm-src${managed ? " dm-src-managed" : ""}" title="${esc(x.source_file ? (managed ? "Managed by TuxWall · defined in " : "Defined in ") + x.source_file + (managed ? "" : " — import to manage it here") : "Built-in record")}">${srcIcon}<span class="dm-src-name">${esc(srcName || "built-in")}</span></span>`;
      const actions = managed
        ? `<a class="btn btn-sm" href="${esc(target)}" target="_blank" rel="noopener">Open</a>
           ${srcChip}
           ${actBtn("edit", "Edit deception response", `data-id="${esc(x.id)}"`, "dm-edit")}
           ${actBtn("delete", "Delete deception response", `data-id="${esc(x.id)}" data-domain="${esc(x.domain)}" data-managed="1"`, "dm-delete")}`
        : `${srcChip}
           ${actBtn("import", "Import this deception response", `data-id="${esc(x.id)}"`, "dm-import")}
           ${actBtn("delete", "Delete deception response", `data-id="${esc(x.id)}" data-domain="${esc(x.domain)}" data-managed="0"`, "dm-delete")}`;
      return `
      <tr>
        <td><b${x.note || x.port ? ` title="${esc([x.note, x.port ? "port " + x.port : ""].filter(Boolean).join(" · "))}"` : ""}>${esc(x.domain)}</b><span class="dm-ip-inline mono">${esc(x.ip)}</span></td>
        <td class="mono">${esc(x.ip)}</td>
        <td class="mono">${x.port ? `<span class="dm-port">:${esc(x.port)}</span>` : `<span class="muted">—</span>`}</td>
        <td class="muted">${esc(x.note || "")}</td>
        <td><div class="wg-actions">${actions}</div></td>
      </tr>`;
    }).join("") || '<tr><td colspan="5" class="empty">No local domains yet. Add one above.</td></tr>';

    els.dmImportAll.hidden = !domains.some((x) => x.managed === false);
  }

  async function refreshDomains() {
    try {
      const data = await fetchJSON("/api/domains");
      renderDomains(data);
    } catch (err) {
      showBanner(true, "Domains error: " + err.message);
    }
  }

  function bindDomainActions() {
    els.dmAdd.addEventListener("click", async () => {
      const importing = !!state.domEditSource;
      const payload = {
        domain: els.dmDomain.value.trim(),
        ip: els.dmIp.value.trim(),
        port: els.dmPort.value.trim(),
        note: els.dmNote.value.trim(),
      };
      if (state.domEditId && !importing) payload.id = state.domEditId;
      if (!payload.domain || !payload.ip) {
        els.dmHint.textContent = "Enter a domain and an IP address.";
        return;
      }
      els.dmAdd.disabled = true;
      try {
        const data = await postJSON(
          importing ? "/api/domains/import"
            : (state.domEditId ? "/api/domains/update" : "/api/domains/add"),
          payload
        );
        resetDomainForm();
        renderDomains(data);
      } catch (err) {
        els.dmHint.textContent = "Error: " + err.message;
      } finally {
        els.dmAdd.disabled = false;
      }
    });

    [els.dmDomain, els.dmIp, els.dmPort, els.dmNote].forEach((input) => {
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") els.dmAdd.click();
      });
    });

    els.dmCancel.addEventListener("click", resetDomainForm);

    els.dmImportAll.addEventListener("click", async () => {
      if (!(await window.twConfirm("Import all existing records into the tuxwall-managed list?"))) return;
      els.dmImportAll.disabled = true;
      try {
        const data = await postJSON("/api/domains/import-all", {});
        renderDomains(data);
      } catch (err) {
        showBanner(true, "Import all: " + err.message);
      } finally {
        els.dmImportAll.disabled = false;
      }
    });

    els.dmBody.addEventListener("click", async (e) => {
      const edit = e.target.closest(".dm-edit");
      const imp = e.target.closest(".dm-import");
      const del = e.target.closest(".dm-delete");
      if (edit) {
        const entry = state.domains.find((x) => x.id === edit.dataset.id);
        if (!entry) return;
        state.domEditId = entry.id;
        state.domEditSource = null;
        els.dmDomain.value = entry.domain;
        els.dmIp.value = entry.ip;
        els.dmPort.value = entry.port || "";
        els.dmNote.value = entry.note || "";
        els.dmAdd.textContent = "Save Changes";
        els.dmCancel.hidden = false;
        els.dmHint.textContent = "";
        els.dmDomain.focus();
        return;
      }
      if (imp) {
        const entry = state.domains.find((x) => x.id === imp.dataset.id);
        if (!entry) return;
        state.domEditSource = entry;
        state.domEditId = null;
        els.dmDomain.value = entry.domain;
        els.dmIp.value = entry.ip;
        els.dmPort.value = entry.port || "";
        els.dmNote.value = entry.note || "";
        els.dmAdd.textContent = "Import Domain";
        els.dmCancel.hidden = false;
        els.dmHint.textContent = "This record will move into the tuxwall-managed list so you can edit it later.";
        els.dmDomain.focus();
        return;
      }
      if (del) {
        const managed = del.dataset.managed === "1";
        const msg = managed
          ? `Delete local domain "${del.dataset.domain}"? It will stop resolving on your LAN.`
          : `Delete local domain "${del.dataset.domain}"? It will be removed from your unbound config file.`;
        if (!(await window.twConfirm(msg))) return;
        del.disabled = true;
        try {
          const data = await postJSON("/api/domains/delete", { id: del.dataset.id });
          if (state.domEditId === del.dataset.id || (state.domEditSource && state.domEditSource.id === del.dataset.id)) resetDomainForm();
          renderDomains(data);
        } catch (err) {
          showBanner(true, "Delete domain: " + err.message);
        }
      }
    });
  }

  let _fwData = null;
  let _fwFilterText = "";
  let _fwFilterIface = "";   // "" = all, "__none__" = rules without iface

  function fwActionMeta(verb) {
    switch ((verb || "").toUpperCase()) {
      case "ALLOW":  return { cls: "fw-act-pass",   label: "Pass" };
      case "DENY":   return { cls: "fw-act-block",  label: "Block" };
      case "REJECT": return { cls: "fw-act-reject", label: "Reject" };
      case "LIMIT":  return { cls: "fw-act-limit",  label: "Limit" };
      default:       return { cls: "fw-act-pass",   label: verb || "?" };
    }
  }

  function fwRuleDirection(r) {
    if (r.direction) return r.direction;
    return (r.action || "").includes("OUT") ? "OUT" : "IN";
  }

  function renderFwRules() {
    if (!_fwData) return;
    const rules = _fwData.rules || [];
    const q = _fwFilterText.trim().toLowerCase();
    const rows = rules.filter((r) => {
      if (_fwFilterIface === "__none__" && r.iface) return false;
      if (_fwFilterIface && _fwFilterIface !== "__none__" && (r.iface || "") !== _fwFilterIface) return false;
      if (!q) return true;
      const hay = [r.number, r.to, r.from, r.action, r.iface, r.proto,
                   r.port, r.src, r.dst].join(" ").toLowerCase();
      return hay.includes(q);
    });
    if (!rows.length) {
      els.fwRulesBody.innerHTML = `<tr><td colspan="9" class="empty empty-sm">${rules.length ? "No rules match the current filter." : "No firewall rules configured."}</td></tr>`;
      return;
    }
    els.fwRulesBody.innerHTML = rows.map((r) => {
      const a = fwActionMeta(r.verb || (r.action || "").split(" ")[0]);
      const dir = fwRuleDirection(r);
      // owner data for firewall-plus.js (lock, owner chip, group filter)
      return `
      <tr data-num="${r.number != null ? r.number : ""}" data-to="${esc(r.to || "")}" data-action="${esc(r.action || "")}" data-from="${esc(r.from || "")}" data-owner="${esc(r.owner || "")}" data-managed="${r.managed ? "1" : ""}" data-group="${esc(r.group || "")}" data-owner-label="${esc(r.owner_label || "")}" data-owner-reason="${esc(r.owner_reason || "")}">
        <td class="mono muted">${r.number != null ? r.number : "—"}</td>
        <td><span class="fw-act ${a.cls}">${a.label}</span></td>
        <td><span class="fw-dir fw-dir-${dir.toLowerCase()}">${dir}</span></td>
        <td>${r.iface ? `<span class="fw-iface mono">${esc(r.iface)}</span>` : `<span class="muted">any</span>`}</td>
        <td class="mono">${esc(r.src || r.from || "")}</td>
        <td class="mono">${esc(r.dst || r.to || "")}</td>
        <td class="mono">${r.port ? esc(r.port) : `<span class="muted">any</span>`}</td>
        <td>${r.proto ? `<span class="fw-proto-badge">${esc(r.proto)}</span>` : `<span class="muted">any</span>`}${r.v6 ? `<span class="fw-v6-badge">v6</span>` : ""}</td>
        <td>${r.number ? `
          ${actBtn("up", "Move rule up", `data-num="${r.number}" data-dir="up"`, "fw-move")}
          ${actBtn("down", "Move rule down", `data-num="${r.number}" data-dir="down"`, "fw-move")}
          ${actBtn("delete", "Remove rule", `data-num="${r.number}"`, "fw-remove")}` : ""}</td>
      </tr>`;
    }).join("");
  }

  function renderFwIfaceChips() {
    if (!_fwData) return;
    const counts = {};
    let anyCount = 0;
    (_fwData.rules || []).forEach((r) => {
      if (r.iface) counts[r.iface] = (counts[r.iface] || 0) + 1;
      else anyCount++;
    });
    const ifaces = Object.keys(counts).sort();
    const box = document.getElementById("fw-iface-chips");
    const chipColors = { "": "var(--accent)", "__none__": "#a371f7" };
    const chipColor = (i) => chipColors[i] || ({ enp5s0: "var(--green)", enp6s0: "var(--amber)", wg0: "#39c5cf" }[i] || "#39c5cf");
    const chip = (label, val, count) =>
      `<button class="fw-chip${_fwFilterIface === val ? " active" : ""}" type="button" style="--fw-color:${chipColor(val)}" data-fw-iface="${esc(val)}">${esc(label)}${count ? ` <span class="fw-chip-n">${count}</span>` : ""}</button>`;
    box.innerHTML = chip("All", "", "") + chip("any iface", "__none__", anyCount) +
      ifaces.map((i) => chip(i, i, counts[i])).join("");
  }

  function fwLogLevel(d) {
    const lm = (d.logging || "").match(/\((low|medium|high|full)\)/i);
    if (lm) return lm[1].toLowerCase();
    return (d.logging || "").toLowerCase().startsWith("on") ? "low" : "off";
  }

  function renderFwSettings(d) {
    document.getElementById("fw-enabled-toggle").checked =
      (d.status || "").toLowerCase() === "active";
    document.getElementById("fw-def-incoming").value =
      (d.defaults.incoming || "deny").toLowerCase();
    document.getElementById("fw-def-outgoing").value =
      (d.defaults.outgoing || "allow").toLowerCase();
    document.getElementById("fw-log-level").value = fwLogLevel(d);
  }

  // ── Firewall > Traffic: blocked over time, by port (3.6.x) ──────────────
  // traffic.timeline (firewall.py) buckets the blocks of the ufw.log window
  // (last 512 KB) by the top 5 ports + other. The bulk ("other ports", mostly
  // scans spread over many ports) is red, blocked by meaning; the top ports get
  // their own distinct hues so a burst on one port stands out.
  const FW_PORT_COLORS = ["--h-orange", "--h-amber", "--h-pink", "--h-purple", "--h-sky"];
  const fwT = { chart: null, view: null, hidden: new Set(), lkey: "", solo: null };
  function fwTimeRender(d) {
    const host = document.getElementById("fw-time-graph");
    if (!host || !window.TWChart) return;
    if (!fwT.chart) {
      fwT.chart = TWChart.create(host, { kind: "stack", label: "Blocked connection attempts over time, by port",
        empty: "Nothing blocked in the firewall log window. With logging off (Settings) nothing is recorded.",
        yFormat: TWChart.fmt.count, tip: (i) => fwTimeTip(i, false), describe: (i) => fwTimeTip(i, true) });
      host.twChart = fwT.chart;
    }
    const tl = (d.traffic && d.traffic.timeline) || null;
    const strip = document.getElementById("fw-time-strip");
    if (!tl || !tl.rows) {   // older API: no timeline field
      fwT.chart.setData(null);
      strip.innerHTML = `<span><b>${esc(formatNumber(d.traffic.block || 0))}</b> blocked and <b>${esc(formatNumber(d.traffic.allow || 0))}</b> allowed in the recent log window</span>`;
      return;
    }
    const keys = tl.ports.map((p, i) => ({ id: "p" + i, label: p, color: FW_PORT_COLORS[i % FW_PORT_COLORS.length] }))
      .concat([{ id: "other", label: "other ports", color: "--red" }]);
    const rows = tl.rows, step = tl.step || 60;
    const tot = keys.map((_, k) => rows.reduce((a, r) => a + (r[k + 1] || 0), 0));
    const all = tot.reduce((a, b) => a + b, 0);
    fwT.view = { keys, rows, step, tot, all };
    const data = rows.length ? { x0: rows[0][0], x1: rows[rows.length - 1][0] + step, step, t: rows.map((r) => r[0]),
      keys, values: rows.map((r) => r.slice(1)), spikes: [] } : null;
    keys.forEach((k) => fwT.chart.setHidden(k.id, fwT.hidden.has(k.label)));
    fwT.chart.setData(data);
    const lkey = keys.map((k, i) => k.label + ":" + tot[i]).join("|") + "|" + [...fwT.hidden].join(",");
    if (lkey !== fwT.lkey) {
      fwT.lkey = lkey;
      TWChart.legend(document.getElementById("fw-time-legend"), keys.filter((_, i) => tot[i] > 0).map((k) => ({
        id: k.id, label: k.label, color: k.color, on: !fwT.hidden.has(k.label),
        extra: `<b>${esc(formatNumber(tot[keys.indexOf(k)]))}</b>`,
      })), (id, on) => {
        const k = keys.find((x) => x.id === id);
        if (!k) return;
        if (on) fwT.hidden.delete(k.label); else fwT.hidden.add(k.label);
        fwT.solo = null;
        fwT.chart.setHidden(id, !on);
        fwPortRowsMark();
      });
    }
    document.getElementById("fw-time-sub").textContent = rows.length
      ? `${TWChart.fmt.clock(tl.t0)} to ${TWChart.fmt.clock(tl.t1)} · ${fmtStep(step)} slots · the window the firewall log still holds`
      : "Blocked connection attempts per time slot, by port";
    if (!rows.length) { strip.innerHTML = "<span>No blocked attempts in the firewall log window.</span>"; return; }
    const per = rows.map((r) => r.slice(1).reduce((a, b) => a + b, 0));
    const peak = Math.max(...per), pi = per.indexOf(peak);
    const hrs = Math.max(step, tl.t1 - tl.t0) / 3600;
    const allow = d.traffic.allow || 0;
    const igmp = (d.traffic.block || 0) - all;   // IGMP multicast from the ISP is counted in the tile, not charted
    strip.innerHTML = `<span${igmp > 0 ? ` title="Plus ${esc(formatNumber(igmp))} blocked IGMP multicast packets from the ISP (harmless network chatter, not charted)"` : ""}><b class="tw-red">${esc(formatNumber(all))}</b> blocked${igmp > 0 ? " connection attempts" : ""}</span>` +
      `<span>about <b>${esc(formatNumber(Math.round(all / hrs)))}</b> / hour</span>` +
      `<span>busiest <b>${esc(formatNumber(peak))}</b> at ${esc(TWChart.fmt.clock(rows[pi][0]))}</span>` +
      (tot[0] && tot[0] / all >= 0.1 ? `<span>top port <b>${esc(keys[0].label)}</b> · ${esc(Math.round((tot[0] / all) * 100))} %</span>`
        : `<span title="The 5 most blocked ports together are ${esc(Math.round((tot.slice(0, -1).reduce((a, b) => a + b, 0) / all) * 100))} % of the blocks">spread over many ports: typical internet scanning</span>`) +
      `<span title="Allowed packets are only logged for rules with logging on">${allow ? `<b class="tw-green">${esc(formatNumber(allow))}</b> allowed and logged` : "no allowed packets logged"}</span>`;
  }
  function fmtStep(s) { return s >= 3600 ? (s / 3600) + " h" : (s / 60) + " min"; }
  function fwTimeTip(i, plain) {
    const v = fwT.view;
    if (!v || i < 0 || i >= v.rows.length) return "";
    const r = v.rows[i], when = TWChart.fmt.span(r[0], v.step);
    const parts = v.keys.map((k, j) => [k, r[j + 1] || 0]).filter(([k, n]) => n > 0 && !fwT.hidden.has(k.label));
    const sum = parts.reduce((a, [, n]) => a + n, 0);
    if (plain) return `${when}: ${sum} blocked` + (parts.length ? ", " + parts.map(([k, n]) => `${k.label} ${n}`).join(", ") : "");
    return `<div class="twc-tip-h">${esc(when)}</div><div class="twc-tip-total"><b>${esc(formatNumber(sum))}</b> blocked</div>` +
      parts.map(([k, n]) => `<div class="twc-tip-row"><i style="--c:var(${k.color})"></i><span class="mono">${esc(k.label)}</span><b>${esc(formatNumber(n))}</b></div>`).join("");
  }
  // click a row in Top Blocked Ports: show only that port in the chart (click again: all)
  function fwPortSolo(port) {
    const v = fwT.view;
    if (!v || !fwT.chart) return;
    const k = v.keys.find((x) => x.label === port);
    if (!k) return;
    fwT.solo = fwT.solo === port ? null : port;
    fwT.hidden = new Set(fwT.solo ? v.keys.filter((x) => x.label !== port).map((x) => x.label) : []);
    v.keys.forEach((x) => fwT.chart.setHidden(x.id, fwT.hidden.has(x.label)));
    fwT.lkey = "";
    fwTimeRender(_fwData);
    fwPortRowsMark();
  }
  function fwPortRowsMark() {
    els.fwPortsBody.querySelectorAll("tr[data-fw-port]").forEach((tr) => tr.classList.toggle("is-solo", fwT.solo === tr.dataset.fwPort));
  }

  function renderFwTraffic(d) {
    fwTimeRender(d);
    const srcMax = (d.traffic.top_sources && d.traffic.top_sources[0])
      ? d.traffic.top_sources[0].count : 1;
    els.fwSourcesBody.innerHTML = (d.traffic.top_sources || []).map((s) => `
      <tr>
        <td class="mono">${esc(s.ip)}</td>
        <td>${formatNumber(s.count)}</td>
        <td><div class="bar"><div class="bar-fill bar-fill-err" style="width:${Math.round(s.count / srcMax * 100)}%"></div></div></td>
        <td>${actBtn("ban", "Block this source with a deny rule", `data-ip="${esc(s.ip)}"`, "fw-block-src")}</td>
      </tr>`).join("") || `<tr><td colspan="4" class="empty empty-sm">No blocked sources in the recent log window</td></tr>`;

    const portMax = (d.traffic.top_ports && d.traffic.top_ports[0])
      ? d.traffic.top_ports[0].count : 1;
    const tlPorts = (d.traffic.timeline && d.traffic.timeline.ports) || [];
    els.fwPortsBody.innerHTML = (d.traffic.top_ports || []).map((p) => {
      const ci = tlPorts.indexOf(p.port);
      const sw = `<i class="fw-port-sw" style="--c:var(${ci >= 0 ? FW_PORT_COLORS[ci % FW_PORT_COLORS.length] : "--red"})"></i>`;
      return `
      <tr${ci >= 0 ? ` data-fw-port="${esc(p.port)}" class="fw-port-click" tabindex="0" title="Show only ${esc(p.port)} in the chart"` : ""}>
        <td class="mono">${sw}${esc(p.port)}</td>
        <td>${formatNumber(p.count)}</td>
        <td><div class="bar"><div class="bar-fill bar-fill-err" style="width:${Math.round(p.count / portMax * 100)}%"></div></div></td>
      </tr>`; }).join("") || `<tr><td colspan="3" class="empty empty-sm">No blocked ports in the recent log window</td></tr>`;
    fwPortRowsMark();
    if (!els.fwPortsBody.dataset.soloWired) {
      els.fwPortsBody.dataset.soloWired = "1";
      const go = (e) => { const tr = e.target.closest("tr[data-fw-port]"); if (tr) fwPortSolo(tr.dataset.fwPort); };
      els.fwPortsBody.addEventListener("click", go);
      els.fwPortsBody.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(e); } });
    }

    els.fwEventsBody.innerHTML = (d.traffic.recent || []).map((e) => `
      <tr>
        <td class="mono">${esc(e.ts.split("T")[1]?.slice(0, 8) || e.ts)}</td>
        <td><span class="badge ${e.action === "BLOCK" ? "badge-err" : "badge-ok"}">${esc(e.action)}</span></td>
        <td class="mono">${esc(e.in || e.out || "—")}</td>
        <td class="mono">${esc(e.src)}</td>
        <td class="mono">${esc(e.dst)}</td>
        <td class="mono">${esc(e.dpt ? e.dpt + "/" + e.proto : e.proto || "—")}</td>
        <td>${e.action === "BLOCK" && e.src ? actBtn("ban", "Block this source with a deny rule", `data-ip="${esc(e.src)}"`, "fw-block-src") : ""}</td>
      </tr>`).join("") || `<tr><td colspan="7" class="empty empty-sm">No recent events</td></tr>`;
  }

  function renderFirewall(d) {
    if (!d.ok) {
      showBanner(true, d.error || "Firewall stats unavailable");
      return;
    }
    _fwData = d;
    els.fwStatus.textContent = d.status ? d.status[0].toUpperCase() + d.status.slice(1) : "—";
    els.fwIncoming.textContent = d.defaults.incoming || "—";
    els.fwOutgoing.textContent = d.defaults.outgoing || "—";
    els.fwRules.textContent = formatNumber(d.rules.length);
    els.fwBlocks.textContent = formatNumber(d.traffic.block);
    els.fwAllows.textContent = formatNumber(d.traffic.allow);
    els.fwLogging.textContent = "Logging: " + fwLogLevel(d);
    renderFwRules();
    renderFwIfaceChips();
    renderFwTraffic(d);
    renderFwSettings(d);
    if (window.FirewallBento) window.FirewallBento.render(d);
  }

  // ── Port Forwarding module ─────────────────────────────────────────────────

  async function refreshPortForward() {
    try {
      const [pfData, leaseData] = await Promise.all([
        fetchJSON("/api/portforward"),
        fetchJSON("/api/leases"),
      ]);

      // Populate internal IP dropdown with known hosts
      const ipSel = document.getElementById("pf-int-ip");
      const leases = (leaseData.leases || []).slice()
        .sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }));
      ipSel.innerHTML = leases.map(l => {
        const label = l.hostname ? `${esc(l.ip)} — ${esc(l.hostname)}` : esc(l.ip);
        return `<option value="${esc(l.ip)}">${label}</option>`;
      }).join("");

      // Render table
      const tbody = document.querySelector("#pf-table tbody");
      const rules = pfData.rules || [];
      if (!rules.length) {
        tbody.innerHTML = `<tr><td colspan="8" class="empty empty-sm">No port forwarding rules configured</td></tr>`;
        return;
      }
      tbody.innerHTML = rules.map(r => {
        const statusClass = r.active ? "pf-status-active" : "pf-status-inactive";
        const statusText  = r.active ? "Active" : "Inactive";
        const toggleLabel = r.enabled ? "Disable" : "Enable";
        const protoLabel  = r.proto === "both" ? "TCP+UDP" : r.proto.toUpperCase();
        return `<tr>
          <td>${r.label ? esc(r.label) : '<span class="muted">—</span>'}</td>
          <td><span class="pf-proto-badge">${esc(protoLabel)}</span></td>
          <td class="mono">${esc(r.ext_port)}</td>
          <td class="muted" style="font-size:1.1rem;text-align:center">→</td>
          <td class="mono">${esc(r.int_ip)}</td>
          <td class="mono">${esc(r.int_port)}</td>
          <td><span class="pf-status ${statusClass}">${statusText}</span></td>
          <td>
            ${actBtn("power", toggleLabel + " port forwarding", `data-id="${esc(r.id)}" data-enabled="${r.enabled}"`, "pf-toggle-btn" + (r.enabled ? " act-danger" : ""))}
            ${actBtn("delete", "Delete port forward", `data-id="${esc(r.id)}"`, "pf-del-btn")}
          </td>
        </tr>`;
      }).join("");

      // Bind table buttons
      document.querySelectorAll(".pf-toggle-btn").forEach(btn => {
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          try {
            const r = await fetchJSON("/api/portforward/toggle", {
              method: "POST", body: JSON.stringify({ id: btn.dataset.id })
            });
            if (!r.ok) throw new Error(r.error || "Failed");
            refreshPortForward();
          } catch (err) { window.twAlert("Error: " + err.message); btn.disabled = false; }
        });
      });

      document.querySelectorAll(".pf-del-btn").forEach(btn => {
        btn.addEventListener("click", async () => {
          if (!(await window.twConfirm("Delete this port forward rule?"))) return;
          btn.disabled = true;
          try {
            const r = await fetchJSON("/api/portforward/delete", {
              method: "POST", body: JSON.stringify({ id: btn.dataset.id })
            });
            if (!r.ok) throw new Error(r.error || "Failed");
            refreshPortForward();
          } catch (err) { window.twAlert("Error: " + err.message); btn.disabled = false; }
        });
      });

    } catch (err) {
      console.error("Port forward refresh error:", err);
    }
  }

  document.getElementById("pf-add-btn").addEventListener("click", async () => {
    const btn     = document.getElementById("pf-add-btn");
    const hint    = document.getElementById("pf-hint");
    const extPort = document.getElementById("pf-ext-port").value.trim();
    const proto   = document.getElementById("pf-proto").value;
    const intIp   = document.getElementById("pf-int-ip").value;
    const intPort = document.getElementById("pf-int-port").value.trim() || extPort;
    const label   = document.getElementById("pf-label").value.trim();

    hint.textContent = "";
    if (!extPort || !intIp) { hint.textContent = "External port and internal host are required."; return; }

    btn.disabled = true;
    hint.textContent = "Adding…";
    try {
      const r = await fetchJSON("/api/portforward/add", {
        method: "POST",
        body: JSON.stringify({ ext_port: Number(extPort), proto, int_ip: intIp, int_port: Number(intPort), label })
      });
      if (!r.ok) throw new Error(r.error || "Failed");
      document.getElementById("pf-ext-port").value = "";
      document.getElementById("pf-int-port").value = "";
      document.getElementById("pf-label").value    = "";
      hint.textContent = "✓ Rule added";
      refreshPortForward();
    } catch (err) {
      hint.textContent = "Error: " + err.message;
    } finally {
      btn.disabled = false;
    }
  });

  // ── DMZ module ─────────────────────────────────────────────────────────────

  async function refreshDmz() {
    try {
      const data = await fetchJSON("/api/dmz");
      const clients = data.clients || [];
      const tbody = document.querySelector("#dmz-table tbody");

      if (!clients.length) {
        tbody.innerHTML = `<tr><td colspan="7" class="empty empty-sm">No DHCP clients found</td></tr>`;
        return;
      }

      tbody.innerHTML = clients.map(c => {
        const onlineDot = c.online
          ? `<span class="dmz-dot dmz-dot-green" title="Online"></span>`
          : `<span class="dmz-dot dmz-dot-grey" title="Offline"></span>`;

        const staticBadge = c.has_reservation
          ? `<span class="dmz-badge dmz-badge-green">Static</span>`
          : `<span class="dmz-badge dmz-badge-amber" title="Add a DHCP reservation for reliable port forwarding">Dynamic</span>`;

        const dmzBadge = c.dmz_enabled
          ? `<span class="dmz-badge dmz-badge-red">DMZ ON</span>`
          : `<span class="dmz-badge dmz-badge-grey">Off</span>`;

        const btnClass = c.dmz_enabled ? "btn-danger" : "btn";
        const btnLabel = c.dmz_enabled ? "Disable DMZ" : "Enable DMZ";
        const btnTitle = c.dmz_enabled
          ? "Remove iptables isolation rules for this client"
          : c.has_reservation
            ? "Apply iptables FORWARD DROP rules — blocks this client from reaching other LAN hosts"
            : "⚠ No static reservation — enable anyway (IP may change on lease renewal)";

        return `<tr class="${c.dmz_enabled ? "dmz-row-active" : ""}">
          <td>${c.hostname ? esc(c.hostname) : '<span class="muted">—</span>'}</td>
          <td class="mono">${esc(c.ip)}</td>
          <td class="mono muted" style="font-size:0.78rem">${esc(c.mac)}</td>
          <td style="text-align:center">${onlineDot}</td>
          <td>${staticBadge}</td>
          <td>${dmzBadge}</td>
          <td>
            ${actBtn("power", btnTitle, `data-ip="${esc(c.ip)}" data-enabled="${c.dmz_enabled}"`, "dmz-toggle-btn" + (c.dmz_enabled ? " act-danger" : ""))}
          </td>
        </tr>`;
      }).join("");

      // Bind toggle buttons
      document.querySelectorAll(".dmz-toggle-btn").forEach(btn => {
        btn.addEventListener("click", async () => {
          const ip      = btn.dataset.ip;
          const enabled = btn.dataset.enabled === "true";
          const action  = enabled ? "disable" : "enable";

          if (!enabled) {
            const confirmed = (await window.twConfirm(`Enable DMZ isolation for ${ip}?\n\n` +
              `This will:\n` +
              `  • Block ${ip} from reaching other LAN hosts\n` +
              `  • Allow ${ip} to reach the gateway and internet\n` +
              `  • Allow inbound connections from the internet (via port forwards)\n\n` +
              `The rest of your network will NOT be able to initiate connections to ${ip}.`));
            if (!confirmed) return;
          } else {
            if (!(await window.twConfirm(`Disable DMZ isolation for ${ip}? The client will regain full LAN access.`))) return;
          }

          btn.disabled = true;
          try {
            const r = await fetchJSON(`/api/dmz/${action}`, {
              method: "POST", body: JSON.stringify({ ip })
            });
            if (!r.ok) throw new Error(r.error || "Failed");
            refreshDmz();
          } catch (err) {
            window.twAlert("Error: " + err.message);
            btn.disabled = false;
          }
        });
      });

    } catch (err) {
      console.error("DMZ refresh error:", err);
    }
  }

  // ── end Port Forwarding / DMZ module ──────────────────────────────────────

  async function refreshFirewall() {
    try {
      const data = await fetchJSON("/api/firewall");
      renderFirewall(data);
    } catch (err) {
      showBanner(true, "Firewall stats error: " + err.message);
    }
  }

  function bindFirewallActions() {
    // ── OPNsense-style sub-tabs ─────────────────────────────────────────
    document.querySelectorAll("#fw-subtabs .fw-subtab").forEach((btn) => {
      btn.addEventListener("click", () => {
        document.querySelectorAll("#fw-subtabs .fw-subtab").forEach((b) =>
          b.classList.toggle("active", b === btn));
        document.querySelectorAll("#view-firewall .fw-pane").forEach((p) => {
          p.hidden = p.dataset.fwPane !== btn.dataset.fwPane;
        });
      });
    });

    // ── Add-rule modal ──────────────────────────────────────────────────
    const fwModal = document.getElementById("fw-add-modal");
    const fwModalHint = document.getElementById("fw-hint-modal");
    const fwCloseModal = () => { fwModal.hidden = true; };
    document.getElementById("fw-add-open").addEventListener("click", () => {
      fwModalHint.textContent = "";
      fwModal.hidden = false;
      els.fwPort.focus();
    });
    document.getElementById("fw-add-modal-close").addEventListener("click", fwCloseModal);
    document.getElementById("fw-add-cancel").addEventListener("click", fwCloseModal);
    fwModal.addEventListener("click", (e) => { if (e.target === fwModal) fwCloseModal(); });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !fwModal.hidden) fwCloseModal();
    });

    async function refreshInterfaces() {
      try {
        const data = await fetchJSON("/api/firewall/interfaces");
        if (!data.ok) return;
        const sel = els.fwIface;
        const current = sel.value;
        sel.innerHTML = '<option value="">any interface</option>' + (data.interfaces || []).map((i) =>
          `<option value="${esc(i.name)}">${esc(i.name)}${i.up ? "" : " (down)"}</option>`
        ).join("");
        if (current) sel.value = current;
      } catch (err) {
        /* leave the empty option */
      }
    }
    function buildRuleFromForm() {
      const action = els.fwAction.value;
      const direction = els.fwDirection.value;
      const iface = els.fwIface.value;
      const from = els.fwFrom.value.trim();
      const family = els.fwFamily.value;
      const proto = els.fwProto.value;
      const port = els.fwPort.value.trim();

      const parts = [action, direction];
      if (iface) parts.push("on", iface);
      let source = from;
      if (!source) {
        if (family === "v4") source = "0.0.0.0/0";
        else if (family === "v6") source = "::/0";
        else source = "any";
      }
      parts.push("from", source);
      if (port) {
        parts.push("to", "any", "port", port);
        if (proto === "tcp" || proto === "udp") parts.push("proto", proto);
      } else if (!iface && !from) {
        throw new Error("Enter an interface, source, or port");
      }
      return parts.join(" ");
    }

    async function addRule(rule) {
      els.fwHint.textContent = "";
      fwModalHint.textContent = "";
      try {
        await postJSON("/api/firewall/allow", { rule });
        els.fwHint.textContent = "Rule added: " + rule;
        els.fwPort.value = "";
        els.fwFrom.value = "";
        fwModalHint.textContent = "";
        fwCloseModal();
        await refreshFirewall();
      } catch (err) {
        fwModalHint.textContent = "Error: " + err.message;
        els.fwHint.textContent = "Error: " + err.message;
        throw err;
      }
    }

    els.fwAdd.addEventListener("click", async () => {
      let rule;
      try {
        rule = buildRuleFromForm();
      } catch (err) {
        els.fwHint.textContent = err.message;
        return;
      }
      els.fwAdd.disabled = true;
      try {
        await addRule(rule);
      } finally {
        els.fwAdd.disabled = false;
      }
    });

    els.fwPort.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.fwAdd.click();
    });

    els.fwAddCustom.addEventListener("click", async () => {
      const rule = els.fwRule.value.trim();
      if (!rule) return;
      els.fwAddCustom.disabled = true;
      try {
        await addRule(rule);
        els.fwRule.value = "";
      } finally {
        els.fwAddCustom.disabled = false;
      }
    });

    els.fwRule.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.fwAddCustom.click();
    });

    els.fwRulesBody.addEventListener("click", async (e) => {
      const moveBtn = e.target.closest(".fw-move");
      if (moveBtn) {
        // ufw evaluates top-down, so reordering past a rule with a
        // different action (allow vs deny) changes what traffic matches.
        if (!(await window.twConfirm(`Move rule ${moveBtn.dataset.num} ${moveBtn.dataset.dir === "up" ? "above" : "below"} its neighbour? ` +
          "Rules are evaluated top-down — if the two rules overlap with different actions, the effective outcome changes."))) return;
        moveBtn.disabled = true;
        try {
          const mrow = moveBtn.closest("tr");
          const res = await postJSON("/api/firewall/move",
            { number: moveBtn.dataset.num, direction: moveBtn.dataset.dir,
              to: mrow ? mrow.dataset.to : "", action: mrow ? mrow.dataset.action : "",
              from: mrow ? mrow.dataset.from : "" });
          els.fwHint.textContent = res.move?.note
            ? "Rule moved" + res.move.note : "Rule moved.";
          await refreshFirewall();
        } catch (err) {
          els.fwHint.textContent = "Error: " + err.message;
          moveBtn.disabled = false;
        }
        return;
      }
      const btn = e.target.closest(".fw-remove");
      if (!btn) return;
      if (!(await window.twConfirm("Remove this firewall rule?"))) return;
      btn.disabled = true;
      try {
        const row = btn.closest("tr");
        const cells = row ? row.querySelectorAll("td") : [];
        await postJSON("/api/firewall/delete", {
          number: btn.dataset.num,
          to: row ? (row.dataset.to || (cells[0] ? cells[0].textContent.trim() : "")) : "",
          action: row ? (row.dataset.action || (cells[1] ? cells[1].textContent.trim() : "")) : "",
          from: row ? (row.dataset.from || (cells[2] ? cells[2].textContent.trim() : "")) : "",
        });
        els.fwHint.textContent = "Rule removed.";
        await refreshFirewall();
      } catch (err) {
        els.fwHint.textContent = "Error: " + err.message;
        btn.disabled = false;
      }
    });

    async function firewallOp(payload) {
      els.fwHint.textContent = "Working…";
      const res = await postJSON("/api/firewall/reset", payload);
      if (!res.ok) throw new Error(res.error || "request failed");
      els.fwHint.textContent = "baseline restored" +
        (res.verified ? "" : " — live rules differ from baseline, verify manually");
      await refreshFirewall();
      return res;
    }

    // ── Rules filtering: search + interface chips ───────────────────────
    els.fwSearch.addEventListener("input", () => {
      _fwFilterText = els.fwSearch.value;
      renderFwRules();
    });
    document.getElementById("fw-iface-chips").addEventListener("click", (e) => {
      const chip = e.target.closest(".fw-chip");
      if (!chip) return;
      _fwFilterIface = chip.dataset.fwIface || "";
      renderFwIfaceChips();
      renderFwRules();
    });

    // ── One-click block on traffic views ────────────────────────────────
    async function blockSource(ip) {
      if (!(await window.twConfirm(`Add a firewall rule blocking all traffic from ${ip}?`))) return;
      try {
        await postJSON("/api/firewall/allow", { rule: `deny from ${ip}` });
        els.fwHint.textContent = "Blocked source: " + ip;
        await refreshFirewall();
      } catch (err) {
        els.fwHint.textContent = "Error: " + err.message;
      }
    }
    [els.fwSourcesBody, els.fwEventsBody].forEach((tbody) => {
      if (!tbody) return;
      tbody.addEventListener("click", (e) => {
        const btn = e.target.closest(".fw-block-src");
        if (btn) blockSource(btn.dataset.ip);
      });
    });

    // ── Live view auto-refresh ──────────────────────────────────────────
    setInterval(() => {
      if (state.activeView !== "firewall") return;
      const active = document.querySelector("#fw-subtabs .fw-subtab.active");
      const live = document.getElementById("fw-live-toggle");
      if (active && active.dataset.fwPane === "traffic" && live && live.checked) {
        refreshFirewall();
      }
    }, 5000);

    // ── Settings pane ───────────────────────────────────────────────────
    document.getElementById("fw-settings-apply").addEventListener("click", async () => {
      const btn = document.getElementById("fw-settings-apply");
      const hint = document.getElementById("fw-settings-hint");
      if (!_fwData) return;
      const wantEnabled = document.getElementById("fw-enabled-toggle").checked;
      const wasEnabled = (_fwData.status || "").toLowerCase() === "active";
      const di = document.getElementById("fw-def-incoming").value;
      const dot = document.getElementById("fw-def-outgoing").value;
      const lv = document.getElementById("fw-log-level").value;
      hint.textContent = "";
      if (!wantEnabled && wasEnabled &&
          !(await window.twConfirm("Disable the firewall?\n\nThis turns off ALL packet filtering until re-enabled."))) {
        return;
      }
      btn.disabled = true;
      hint.textContent = "Applying…";
      try {
        if (wantEnabled !== wasEnabled) {
          await postJSON("/api/firewall/enable", { enabled: wantEnabled });
        }
        if (di !== (_fwData.defaults.incoming || "").toLowerCase()) {
          await postJSON("/api/firewall/default", { direction: "incoming", policy: di });
        }
        if (dot !== (_fwData.defaults.outgoing || "").toLowerCase()) {
          await postJSON("/api/firewall/default", { direction: "outgoing", policy: dot });
        }
        if (lv !== fwLogLevel(_fwData)) {
          await postJSON("/api/firewall/logging", { level: lv });
        }
        hint.textContent = "Settings applied.";
        await refreshFirewall();
      } catch (err) {
        hint.textContent = "Error: " + err.message;
      } finally {
        btn.disabled = false;
      }
    });

    els.fwBaseline.addEventListener("click", async () => {
      if (!(await window.twConfirm("Save the current live ruleset as the restore baseline?"))) return;
      els.fwBaseline.disabled = true;
      try {
        const res = await postJSON("/api/firewall/reset", { action: "save" });
        if (!res.ok) throw new Error(res.error || "request failed");
        els.fwHint.textContent = "Baseline saved.";
      } catch (err) {
        els.fwHint.textContent = "Error: " + err.message;
      } finally {
        els.fwBaseline.disabled = false;
      }
    });

    els.fwReset.addEventListener("click", async () => {
      if (!(await window.twConfirm("Restore the saved baseline?\n\n" +
        "This atomically replaces all IPv4/IPv6 tables " +
        "(filter/nat/mangle/raw) with the saved baseline rules. " +
        "Any rules added since the baseline was saved will be lost. " +
        "Your SSH session and internet should survive, but use the LAN connection to be safe."))) return;
      els.fwReset.disabled = true;
      try {
        await firewallOp({ action: "restore" });
      } catch (err) {
        els.fwHint.textContent = "Error: " + err.message;
      } finally {
        els.fwReset.disabled = false;
      }
    });

    refreshInterfaces();
  }

  // ════════════════════════════════════════════════════════════════════════
  // Attack map — Overview, Security ▸ Attacks, configured in Settings ▸ Map
  // ════════════════════════════════════════════════════════════════════════
  let secMap = null;
  let ovMap = null;
  const SVG_NS = "http://www.w3.org/2000/svg";
  const XLINK_NS = "http://www.w3.org/1999/xlink";
  const DEFAULT_TARGET = { lat: 39.9526, lon: -75.1652 }; // Philadelphia - fallback if no location set
  function routerTarget() {
    if (state.routerLat != null && state.routerLon != null) {
      return { lat: Number(state.routerLat), lon: Number(state.routerLon) };
    }
    return DEFAULT_TARGET;
  }

  // ── FX preferences (Settings ▸ Map) ──────────────────────────────────────
  const MAP_FX_KEY = "tuxwall.map.fx";
  const MAP_FX_DEFAULTS = {
    palette: "crimson",
    density: "normal",   // calm | normal | intense
    arcs: true,
    particles: true,
    pulses: true,
    impacts: true,
    sweep: true,
    grid: true,
    scanlines: true,
    vignette: true,
    frame: true,
    hud: true,
    feed: true,
    legend: true,
  };
  let mapFx = Object.assign({}, MAP_FX_DEFAULTS);
  function loadMapFx() {
    try {
      const raw = JSON.parse(localStorage.getItem(MAP_FX_KEY) || "{}");
      for (const k of Object.keys(MAP_FX_DEFAULTS)) {
        if (raw[k] !== undefined) mapFx[k] = raw[k];
      }
    } catch (_) {}
  }
  function saveMapFx() {
    try { localStorage.setItem(MAP_FX_KEY, JSON.stringify(mapFx)); } catch (_) {}
  }
  loadMapFx();

  // Every comet travels at this constant speed (px per ms) regardless of how
  // long its arc is, so nothing ever speeds up, slows down or stalls.
  const ARC_SPEED = 0.19;
  const ARC_SPACING = 230;   // target px between comets in a stream
  // Each pulsing source is 3 animated nodes; past a few dozen the per-frame
  // cost dominates the page. Arcs still cover every source up to the budget.
  const PULSE_MAX = 28;

  const MAP_DENSITY = { calm: 16, normal: 40, intense: 80 };
  function arcBudget() { return MAP_DENSITY[mapFx.density] || MAP_DENSITY.normal; }
  const SEC_ARC_MAX = 40; // legacy alias

  // Severity palettes — index 0 = low … 3 = critical
  const MAP_PALETTES = {
    crimson: [
      { key: "low",      label: "Low",      stroke: "#2ee6ff", glow: "#00b2e0", core: "#d6f8ff" },
      { key: "elevated", label: "Elevated", stroke: "#ffd400", glow: "#ffae00", core: "#fff6c4" },
      { key: "high",     label: "High",     stroke: "#ff8a1f", glow: "#ff6200", core: "#ffe2bd" },
      { key: "critical", label: "Critical", stroke: "#ff2d55", glow: "#ff0033", core: "#ffd3dd" },
    ],
    cyber: [
      { key: "low",      label: "Low",      stroke: "#39f6ff", glow: "#00c8d7", core: "#dcfeff" },
      { key: "elevated", label: "Elevated", stroke: "#7b7bff", glow: "#4a4aff", core: "#e0e0ff" },
      { key: "high",     label: "High",     stroke: "#c45cff", glow: "#9b19ff", core: "#f1dcff" },
      { key: "critical", label: "Critical", stroke: "#ff2fb0", glow: "#ff008c", core: "#ffd6f0" },
    ],
    matrix: [
      { key: "low",      label: "Low",      stroke: "#9bffb0", glow: "#45d46a", core: "#e9fff0" },
      { key: "elevated", label: "Elevated", stroke: "#4bff7d", glow: "#12d14a", core: "#d8ffe4" },
      { key: "high",     label: "High",     stroke: "#d6ff3b", glow: "#9fd400", core: "#f5ffd0" },
      { key: "critical", label: "Critical", stroke: "#ffe14b", glow: "#ffae00", core: "#fff7cf" },
    ],
    amber: [
      { key: "low",      label: "Low",      stroke: "#ffd79a", glow: "#e0a44a", core: "#fff3df" },
      { key: "elevated", label: "Elevated", stroke: "#ffb13d", glow: "#ff8c00", core: "#ffe7c2" },
      { key: "high",     label: "High",     stroke: "#ff7a2f", glow: "#ff4f00", core: "#ffdcc4" },
      { key: "critical", label: "Critical", stroke: "#ff3d2e", glow: "#e01000", core: "#ffd2cd" },
    ],
  };
  // Animation phase is derived from a per-source hash plus elapsed wall-clock
  // time, so when the layer is rebuilt (5s poll, pan, zoom) every arc and pulse
  // resumes exactly where it was instead of snapping back to the start.
  const MAP_EPOCH = Date.now();
  function hashUnit(str) {
    let h = 2166136261;
    const v = String(str);
    for (let i = 0; i < v.length; i++) { h ^= v.charCodeAt(i); h = Math.imul(h, 16777619); }
    return ((h >>> 0) % 10000) / 10000;
  }
  // Negative animation-delay = "start this many ms into the cycle".
  function phaseDelay(key, dur) {
    return -(((hashUnit(key) * dur) + (Date.now() - MAP_EPOCH)) % dur);
  }
  function mapSignature(byIp) {
    return (byIp || []).map((i) => i.ip + ":" + i.count + ":" + i.lat + "," + i.lon).join("|");
  }

  function mapPalette() { return MAP_PALETTES[mapFx.palette] || MAP_PALETTES.crimson; }
  function tierIndex(count) {
    const c = Number(count) || 0;
    if (c >= 100) return 3;
    if (c >= 20) return 2;
    if (c >= 5) return 1;
    return 0;
  }
  function arcTier(count) { return mapPalette()[tierIndex(count)]; }

  function fxLayer(el, cls) {
    const d = document.createElement("div");
    d.className = cls;
    el.appendChild(d);
    return d;
  }

  function createAttackMap(el, target) {
    if (!el || typeof L === "undefined") return null;
    const m = {
      map: L.map(el, { worldCopyJump: true, zoomControl: false }).setView([25, 0], 2),
      target,
      targetEl: null,
      markers: null,
      svg: null,
      lastByIp: null,
      statsEl: null,
      feedEl: null,
      legendEl: null,
      sweepEl: null,
      impactEl: null,
      impactTimer: null,
      uid: (el.id || "map") + "-" + Math.random().toString(36).slice(2, 7),
    };

    L.control.zoom({ position: "bottomright" }).addTo(m.map);

    // Local Natural Earth basemap, theme-coloured and shaded by attack count (worldmap.js)
    m.world = window.TuxWorldMap ? window.TuxWorldMap.attach(m.map) : null;

    // Gateway marker lives in its own overlay above the arcs — a Leaflet
    // marker is trapped in the z-400 map pane and gets buried by the glow.
    m.targetEl = document.createElement("div");
    m.targetEl.className = "sec-target-layer";
    m.targetEl.innerHTML = `<div class="sec-target">
      <span class="sec-target-ring sec-target-ring-3"></span>
      <span class="sec-target-ring sec-target-ring-2"></span>
      <span class="sec-target-ring sec-target-ring-1"></span>
      <span class="sec-target-cross sec-target-cross-h"></span>
      <span class="sec-target-cross sec-target-cross-v"></span>
      <span class="sec-target-core"></span>
      <span class="sec-target-label">GATEWAY</span>
    </div>`;

    // Decorative layers (order here is DOM order; z-index does the stacking)
    fxLayer(el, "sec-map-grid");
    // (target overlay appended later so it sits above the arcs)
    m.sweepEl = fxLayer(el, "sec-map-sweep");
    // NB: must be createElementNS — L.DomUtil.create()/document.createElement()
    // yields an *HTML* <svg> (xhtml namespace) that never paints its children.
    m.svg = document.createElementNS(SVG_NS, "svg");
    m.svg.setAttribute("class", "sec-arcs");
    el.appendChild(m.svg);
    m.impactEl = fxLayer(el, "sec-impact-layer");
    el.appendChild(m.targetEl);
    fxLayer(el, "sec-map-vignette");
    fxLayer(el, "sec-map-scanlines");

    const frame = fxLayer(el, "sec-map-frame");
    frame.innerHTML = `<i class="c1"></i><i class="c2"></i><i class="c3"></i><i class="c4"></i>`;

    // HUD stats
    m.statsEl = fxLayer(el, "sec-map-hud");
    m.statsEl.innerHTML = `
      <div class="sec-hud-top">
        <span class="sec-hud-dot"></span>
        <span class="sec-hud-label">Threat Monitor</span>
        <span class="sec-hud-live">LIVE</span>
      </div>
      <div class="sec-hud-grid">
        <div class="sec-hud-stat"><span class="sec-hud-val" data-hud="attacks">—</span><span class="sec-hud-key">Attacks</span></div>
        <div class="sec-hud-stat"><span class="sec-hud-val" data-hud="sources">—</span><span class="sec-hud-key">Sources</span></div>
      </div>
      <div class="sec-hud-stat sec-hud-origin"><span class="sec-hud-val" data-hud="top">—</span><span class="sec-hud-key">Top origin</span></div>
      <div class="sec-hud-level">
        <div class="sec-hud-level-head"><span>Threat level</span><span data-hud="level">—</span></div>
        <div class="sec-hud-meter"><i data-hud="meter"></i></div>
      </div>`;

    // Live attack feed
    m.feedEl = fxLayer(el, "sec-map-feed");
    m.feedEl.innerHTML = `
      <div class="sec-feed-head"><span class="sec-feed-dot"></span>Live attack feed<span class="sec-feed-count" data-feed="count"></span></div>
      <div class="sec-feed-list" data-feed="list"></div>`;
    // Keep feed interaction from panning/zooming the map underneath
    L.DomEvent.disableClickPropagation(m.feedEl);
    L.DomEvent.disableScrollPropagation(m.feedEl);
    m.feedEl.addEventListener("click", (ev) => {
      const row = ev.target.closest(".sec-feed-row");
      if (!row) return;
      const lat = Number(row.dataset.lat), lon = Number(row.dataset.lon);
      if (!isFinite(lat) || !isFinite(lon)) return;
      m.map.setView([lat, lon], Math.max(m.map.getZoom(), 4), { animate: true });
      const rec = (m.markerIndex || {})[row.dataset.ip];
      if (rec) setTimeout(() => rec.marker.openPopup(), 320);
    });

    // Severity legend
    m.legendEl = fxLayer(el, "sec-map-legend");

    // Redraws are rAF-coalesced; tracer particles are suspended mid-gesture so
    // panning a busy map stays smooth.
    m.map.on("movestart zoomstart", () => { m.moving = true; });
    m.map.on("moveend zoomend", () => { m.moving = false; requestArcDraw(m); });
    m.map.on("move zoom resize", () => requestArcDraw(m));

    m.awake = true;
    m.visible = true;
    if (typeof IntersectionObserver !== "undefined") {
      m.io = new IntersectionObserver((entries) => {
        m.visible = entries.some((e) => e.isIntersecting);
        refreshMapAwake();
      }, { threshold: 0 });
      m.io.observe(el);
    }

    applyMapFxTo(m, true);
    return m;
  }

  // Off-screen or backgrounded maps are stopped outright rather than left
  // animating behind a scrolled viewport.
  function setMapAwake(m, awake) {
    if (!m || !m.map || m.awake === awake) return;
    m.awake = awake;
    m.map.getContainer().classList.toggle("fx-paused", !awake);
    try {
      if (awake) m.svg.unpauseAnimations(); else m.svg.pauseAnimations();
    } catch (_) {}
    if (awake) { scheduleImpacts(m); requestArcDraw(m); }
    else if (m.impactTimer) { clearInterval(m.impactTimer); m.impactTimer = null; }
  }

  function refreshMapAwake() {
    [secMap, ovMap].forEach((m) => {
      if (!m || !m.map) return;
      const el = m.map.getContainer();
      const onScreen = !document.hidden && m.visible !== false && el.clientWidth > 0;
      setMapAwake(m, onScreen);
    });
  }

  function requestArcDraw(m) {
    if (!m || m._raf) return;
    m._raf = requestAnimationFrame(() => { m._raf = null; drawAttackArcs(m); });
  }

  function arcControlPoint(a, b) {
    const dx = b.x - a.x, dy = b.y - a.y;
    const dist = Math.hypot(dx, dy) || 1;
    const k = Math.min(110, dist * 0.26);
    return { x: (a.x + b.x) / 2 - (dy / dist) * k, y: (a.y + b.y) / 2 + (dx / dist) * k };
  }

  function arcPathD(a, b) {
    const c = arcControlPoint(a, b);
    return `M ${a.x.toFixed(1)} ${a.y.toFixed(1)} Q ${c.x.toFixed(1)} ${c.y.toFixed(1)} ${b.x.toFixed(1)} ${b.y.toFixed(1)}`;
  }

  function bezierLength(a, b) {
    const c = arcControlPoint(a, b);
    const steps = 20;
    let len = 0, px = a.x, py = a.y;
    for (let i = 1; i <= steps; i++) {
      const t = i / steps, mt = 1 - t;
      const x = mt * mt * a.x + 2 * mt * t * c.x + t * t * b.x;
      const y = mt * mt * a.y + 2 * mt * t * c.y + t * t * b.y;
      len += Math.hypot(x - px, y - py);
      px = x; py = y;
    }
    return Math.max(1, len);
  }

  function pulseSize(count) {
    return Math.round(Math.min(34, 12 + 8 * Math.log10(Math.max(1, count))));
  }

  function pulsePopupHtml(ip, tier) {
    return `<div class="sec-popup sev-${tier.key}">` +
      `<div class="sec-popup-head"><span class="sec-popup-sev">${tier.label}</span><span class="sec-popup-ip">${esc(ip.ip)}</span></div>` +
      `<div class="sec-popup-loc">${esc(ip.country || "Unknown")}${ip.city ? " · " + esc(ip.city) : ""}</div>` +
      `<div class="sec-popup-hits"><b>${formatNumber(ip.count)}</b> hits · port <span class="mono">${esc(ip.port || "?")}</span></div>` +
      `<div class="sec-popup-time">Last seen ${formatRelative(ip.last)}</div>` +
      `</div>`;
  }

  // Incremental diff keyed by IP. Tearing the layer down and rebuilding it on
  // every poll restarted each pulse animation and slammed any open popup shut.
  function buildAttackPulses(m, byIp) {
    if (!m) return;
    if (!m.markers) m.markers = L.layerGroup().addTo(m.map);
    if (!m.markerIndex) m.markerIndex = {};
    if (!mapFx.pulses) {
      m.markers.clearLayers();
      m.markerIndex = {};
      return;
    }
    const seen = new Set();
    let shown = 0;
    for (const ip of byIp) {        // already sorted by hit count, desc
      if (ip.lat == null || ip.lon == null) continue;
      if (++shown > PULSE_MAX) break;
      const tier = arcTier(ip.count);
      const size = pulseSize(ip.count);
      const popup = pulsePopupHtml(ip, tier);
      seen.add(ip.ip);
      const rec = m.markerIndex[ip.ip];

      if (rec) {
        if (rec.lat !== ip.lat || rec.lon !== ip.lon) {
          rec.marker.setLatLng([ip.lat, ip.lon]);
          rec.lat = ip.lat; rec.lon = ip.lon;
        }
        if (rec.size !== size || rec.tier !== tier.key || rec.palette !== mapFx.palette) {
          // Restyle in place rather than setIcon() — swapping the icon would
          // recreate the node and restart its animation.
          const node = rec.marker.getElement();
          const stack = node && node.querySelector(".sec-pulse-stack");
          if (stack) {
            stack.style.width = size + "px";
            stack.style.height = size + "px";
            stack.style.setProperty("--pulse-color", tier.glow);
            stack.style.setProperty("--pulse-core", tier.core);
          }
          if (node) {
            node.style.width = size + "px";
            node.style.height = size + "px";
            node.style.marginLeft = (-size / 2) + "px";
            node.style.marginTop = (-size / 2) + "px";
          }
          rec.size = size; rec.tier = tier.key; rec.palette = mapFx.palette;
        }
        if (rec.popup !== popup) { rec.marker.setPopupContent(popup); rec.popup = popup; }
        continue;
      }

      const marker = L.marker([ip.lat, ip.lon], {
        icon: L.divIcon({
          className: "sec-pulse-wrap",
          html: `<span class="sec-pulse-stack" style="width:${size}px;height:${size}px;--pulse-color:${tier.glow};--pulse-core:${tier.core};--pulse-delay:${phaseDelay(ip.ip, 2400).toFixed(0)}ms">
            <span class="sec-pulse"></span>
            <span class="sec-pulse sec-pulse-b"></span>
            <span class="sec-pulse-core"></span>
          </span>`,
          iconSize: [size, size],
          iconAnchor: [size / 2, size / 2],
        }),
        keyboard: false,
      });
      marker.bindPopup(popup, { className: "sec-popup-shell" });
      marker.addTo(m.markers);
      m.markerIndex[ip.ip] = {
        marker, size, tier: tier.key, palette: mapFx.palette,
        lat: ip.lat, lon: ip.lon, popup,
      };
    }
    for (const key of Object.keys(m.markerIndex)) {
      if (seen.has(key)) continue;
      m.markers.removeLayer(m.markerIndex[key].marker);
      delete m.markerIndex[key];
    }
  }

  // Expanding shockwave at the gateway whenever a volley lands
  function spawnImpact(m) {
    if (!m || !m.impactEl || !mapFx.impacts) return;
    const el = m.map.getContainer();
    if (!el.clientWidth) return;
    const p = m.map.latLngToContainerPoint([m.target.lat, m.target.lon]);
    if (p.x < -80 || p.y < -80 || p.x > el.clientWidth + 80 || p.y > el.clientHeight + 80) return;
    const ring = document.createElement("span");
    ring.className = "sec-impact";
    ring.style.left = p.x + "px";
    ring.style.top = p.y + "px";
    m.impactEl.appendChild(ring);
    setTimeout(() => ring.remove(), 1100);
  }

  function scheduleImpacts(m) {
    if (!m) return;
    if (m.impactTimer) { clearInterval(m.impactTimer); m.impactTimer = null; }
    if (!mapFx.impacts || m.awake === false) return;
    const n = (m.lastByIp || []).filter((i) => i.lat != null).length;
    if (!n) return;
    const every = Math.max(220, Math.min(1600, 3200 / Math.max(1, Math.min(n, 12))));
    m.impactTimer = setInterval(() => spawnImpact(m), every);
  }

  function drawAttackArcs(m) {
    if (!m || !m.map || !m.svg) return;
    const el = m.map.getContainer();
    const w = el.clientWidth, h = el.clientHeight;
    m.svg.setAttribute("width", w);
    m.svg.setAttribute("height", h);
    m.svg.innerHTML = "";
    if (w < 10 || h < 10) return;

    // Responsive chrome: drop overlays that would crowd a narrow map
    el.classList.toggle("sec-map-compact", w < 860);
    el.classList.toggle("sec-map-tiny", w < 620);

    const tgt = m.map.latLngToContainerPoint([m.target.lat, m.target.lon]);

    // Park the radar sweep on the gateway
    if (m.sweepEl) {
      m.sweepEl.style.left = tgt.x + "px";
      m.sweepEl.style.top = tgt.y + "px";
      const reach = Math.hypot(Math.max(tgt.x, w - tgt.x), Math.max(tgt.y, h - tgt.y));
      const d = Math.max(220, Math.min(1500, reach * 2));
      m.sweepEl.style.width = d + "px";
      m.sweepEl.style.height = d + "px";
    }

    if (m.targetEl) {
      m.targetEl.style.left = tgt.x + "px";
      m.targetEl.style.top = tgt.y + "px";
    }

    const all = (m.lastByIp || []).filter((i) => i.lat != null && i.lon != null);
    const recent = mapFx.arcs ? all.slice(0, arcBudget()) : [];

    const defs = document.createElementNS(SVG_NS, "defs");
    m.svg.appendChild(defs);

    recent.forEach((ip, idx) => {
      const src = m.map.latLngToContainerPoint([ip.lat, ip.lon]);
      const d = arcPathD(src, tgt);
      const len = bezierLength(src, tgt);
      if (len < 20) return;
      const tier = arcTier(ip.count);
      const gid = `${m.uid}-g${idx}`;
      const pid = `${m.uid}-p${idx}`;

      // Gradient: faint at the source, hot white at the gateway
      const grad = document.createElementNS(SVG_NS, "linearGradient");
      grad.setAttribute("id", gid);
      grad.setAttribute("gradientUnits", "userSpaceOnUse");
      grad.setAttribute("x1", src.x); grad.setAttribute("y1", src.y);
      grad.setAttribute("x2", tgt.x); grad.setAttribute("y2", tgt.y);
      const stops = [
        ["0%", tier.stroke, "0.05"],
        ["45%", tier.stroke, "0.45"],
        ["85%", tier.glow, "0.7"],
        ["100%", tier.core, "0.85"],
      ];
      for (const [off, col, op] of stops) {
        const s = document.createElementNS(SVG_NS, "stop");
        s.setAttribute("offset", off);
        s.setAttribute("stop-color", col);
        s.setAttribute("stop-opacity", op);
        grad.appendChild(s);
      }
      defs.appendChild(grad);

      const baseW = Math.min(5, 1.4 + Math.log10(Math.max(1, ip.count)));
      // Tile the dash pattern along the path so that as one comet leaves the
      // gateway the next is already entering — shifting the pattern by exactly
      // one period makes the loop seamless, with no dead time at the wrap.
      const streams = Math.max(1, Math.round(len / ARC_SPACING));
      const period = len / streams;
      const dur = period / ARC_SPEED;
      const delay = phaseDelay(ip.ip, dur);

      // Layer 1 — wide atmospheric glow
      const outerGlow = document.createElementNS(SVG_NS, "path");
      outerGlow.setAttribute("d", d);
      outerGlow.setAttribute("fill", "none");
      outerGlow.setAttribute("stroke", tier.glow);
      outerGlow.setAttribute("stroke-width", baseW * 4);
      outerGlow.setAttribute("stroke-opacity", "0.045");
      outerGlow.setAttribute("stroke-linecap", "round");
      m.svg.appendChild(outerGlow);

      // Layer 2 — the static trail
      const midGlow = document.createElementNS(SVG_NS, "path");
      midGlow.setAttribute("d", d);
      midGlow.setAttribute("fill", "none");
      midGlow.setAttribute("stroke", `url(#${gid})`);
      midGlow.setAttribute("stroke-width", baseW * 1.25);
      midGlow.setAttribute("stroke-opacity", "0.2");
      midGlow.setAttribute("stroke-linecap", "round");
      m.svg.appendChild(midGlow);

      // Layer 3 — the bright comet head sweeping the path
      const head = document.createElementNS(SVG_NS, "path");
      head.setAttribute("id", pid);
      head.setAttribute("d", d);
      head.setAttribute("fill", "none");
      head.setAttribute("stroke", `url(#${gid})`);
      head.setAttribute("stroke-width", baseW * 0.95);
      head.setAttribute("stroke-linecap", "round");
      head.setAttribute("class", "sec-arc-head");
      const dash = Math.max(10, Math.min(46, period * 0.26));
      head.style.strokeDasharray = `${dash.toFixed(1)} ${Math.max(1, period - dash).toFixed(1)}`;
      head.style.setProperty("--len", `-${period.toFixed(1)}`);
      head.style.animationDuration = `${dur.toFixed(0)}ms`;
      head.style.animationDelay = `${delay.toFixed(0)}ms`;
      m.svg.appendChild(head);

      // Layer 4 — tracer particle riding the curve
      if (mapFx.particles && !m.moving) {
        const dot = document.createElementNS(SVG_NS, "circle");
        dot.setAttribute("r", (1.5 + baseW * 0.55).toFixed(2));
        dot.setAttribute("fill", tier.core);
        dot.setAttribute("class", "sec-arc-dot");
        dot.style.setProperty("--dot-glow", tier.glow);
        const pdur = len / ARC_SPEED;   // same px/ms as the dash stream
        const am = document.createElementNS(SVG_NS, "animateMotion");
        am.setAttribute("dur", `${pdur.toFixed(0)}ms`);
        am.setAttribute("begin", `${phaseDelay(ip.ip, pdur).toFixed(0)}ms`);
        am.setAttribute("repeatCount", "indefinite");
        am.setAttribute("rotate", "auto");
        const mp = document.createElementNS(SVG_NS, "mpath");
        mp.setAttributeNS(XLINK_NS, "xlink:href", `#${pid}`);
        mp.setAttribute("href", `#${pid}`);
        am.appendChild(mp);
        dot.appendChild(am);
        m.svg.appendChild(dot);
      }
    });

    updateMapHud(m, all);
    updateMapLegend(m);
  }

  function updateMapHud(m, geo) {
    if (!m || !m.statsEl) return;
    const list = m.lastByIp || [];
    const totalHits = list.reduce((s, i) => s + (i.count || 0), 0);
    const peak = list.reduce((s, i) => Math.max(s, i.count || 0), 0);
    // Top origin = country with the most hits. Reading list[0].country broke
    // whenever the single busiest IP had no geo record (country is "" for any
    // address db-ip City Lite cannot resolve), pinning the read-out at "—".
    const tally = new Map();
    for (const i of list) {
      const c = (i.country || "").trim();
      if (c) tally.set(c, (tally.get(c) || 0) + (i.count || 0));
    }
    let topCountry = "—", best = -1;
    for (const [c, n] of tally) if (n > best) { best = n; topCountry = c; }
    const q = (k) => m.statsEl.querySelector(`[data-hud="${k}"]`);
    const set = (k, v) => { const n = q(k); if (n && n.textContent !== String(v)) { n.textContent = v; n.classList.remove("tick"); void n.offsetWidth; n.classList.add("tick"); } };
    set("attacks", formatNumber(totalHits));
    set("sources", formatNumber(geo.length));
    set("top", topCountry);

    const tier = mapPalette()[tierIndex(peak)];
    const pct = list.length ? Math.max(8, Math.min(100, Math.round((tierIndex(peak) + 1) / 4 * 100))) : 0;
    const lvl = q("level"), meter = q("meter");
    if (lvl) { lvl.textContent = list.length ? tier.label.toUpperCase() : "—"; }
    if (meter) {
      meter.style.width = pct + "%";
      meter.style.background = `linear-gradient(90deg, ${tier.glow}, ${tier.core})`;
      meter.style.boxShadow = `0 0 10px ${tier.glow}`;
    }
    m.statsEl.dataset.sev = list.length ? tier.key : "idle";
  }

  function updateMapLegend(m) {
    if (!m || !m.legendEl) return;
    const pal = mapPalette();
    const counts = [0, 0, 0, 0];
    for (const i of (m.lastByIp || [])) counts[tierIndex(i.count)]++;
    m.legendEl.innerHTML =
      `<span class="sec-leg-title">Severity</span>` +
      pal.map((t, i) =>
        `<span class="sec-leg-item" style="--leg:${t.glow};--leg-core:${t.core}">` +
        `<i></i><span class="sec-leg-label">${t.label}</span><b>${counts[i]}</b></span>`
      ).join("");
  }

  function renderAttackFeed(m) {
    if (!m || !m.feedEl) return;
    const list = (m.lastByIp || []).filter((i) => i.lat != null && i.lon != null).slice(0, 14);
    const body = m.feedEl.querySelector('[data-feed="list"]');
    const cnt = m.feedEl.querySelector('[data-feed="count"]');
    if (cnt) cnt.textContent = (m.lastByIp || []).length ? `${formatNumber((m.lastByIp || []).length)} src` : "";
    if (!body) return;
    if (!list.length) {
      body.innerHTML = `<div class="sec-feed-empty">No geolocated sources</div>`;
      m.feedSig = "";
      return;
    }
    const sig = list.map((i) => i.ip).join("|");
    if (sig === m.feedSig && body.children.length === list.length) {
      // Same sources in the same order — refresh the numbers in place so the
      // rows do not replay their slide-in animation on every poll.
      list.forEach((ip, idx) => {
        const row = body.children[idx];
        if (!row) return;
        const t = arcTier(ip.count);
        row.style.setProperty("--sev", t.glow);
        row.style.setProperty("--sev-core", t.core);
        const hits = row.querySelector(".sec-feed-hits");
        if (hits) hits.textContent = formatNumber(ip.count);
        row.title = `${ip.ip} — ${formatNumber(ip.count)} hits`;
      });
      return;
    }
    m.feedSig = sig;
    body.innerHTML = list.map((ip, idx) => {
      const t = arcTier(ip.count);
      const where = [ip.country || "Unknown", ip.city].filter(Boolean).map(esc).join(" · ");
      return `<button type="button" class="sec-feed-row" style="--sev:${t.glow};--sev-core:${t.core};animation-delay:${idx * 45}ms"` +
        ` data-ip="${esc(ip.ip)}" data-lat="${ip.lat}" data-lon="${ip.lon}" title="${esc(ip.ip)} — ${formatNumber(ip.count)} hits">` +
        `<span class="sec-feed-bar"></span>` +
        `<span class="sec-feed-main"><span class="sec-feed-ip">${esc(ip.ip)}</span>` +
        `<span class="sec-feed-meta">${where}${ip.port ? " · :" + esc(ip.port) : ""}</span></span>` +
        `<span class="sec-feed-hits">${formatNumber(ip.count)}</span></button>`;
    }).join("");
  }

  function renderAttackMap(m, byIp, force, countries) {
    if (!m) return;
    const next = byIp || [];
    m.lastByIp = next;
    if (countries) m.lastCountries = countries;
    if (m.world) m.world.setData(m.lastCountries, next);
    // Only positions and severity tier affect what is drawn. Hit counts tick on
    // almost every poll of a live firewall, but they change the picture only
    // when they cross a tier boundary — so a plain count bump no longer tears
    // down the marker layer and the SVG (that was the 5s stutter).
    const geomSig = next
      .map((i) => i.ip + ":" + i.lat + "," + i.lon + ":" + tierIndex(i.count))
      .join("|");
    buildAttackPulses(m, next);   // cheap incremental diff, runs every poll
    if (force || geomSig !== m.geomSig) {
      m.geomSig = geomSig;
      drawAttackArcs(m);       // also refreshes the HUD and legend
      scheduleImpacts(m);
    } else {
      updateMapHud(m, next.filter((i) => i.lat != null && i.lon != null));
      updateMapLegend(m);
    }
    renderAttackFeed(m);
  }

  // ── FX application ───────────────────────────────────────────────────────
  function applyMapFxTo(m, skipRender) {
    if (!m || !m.map) return;
    const el = m.map.getContainer();
    el.dataset.palette = mapFx.palette;
    const flags = ["sweep", "grid", "scanlines", "vignette", "frame", "hud", "feed", "legend"];
    for (const f of flags) el.classList.toggle("fx-no-" + f, !mapFx[f]);
    if (!skipRender) renderAttackMap(m, m.lastByIp || [], true);
  }
  function applyMapFx() {
    applyMapFxTo(secMap);
    applyMapFxTo(ovMap);
  }

  function initSecurityMap() {
    const el = document.getElementById("sec-map");
    if (!el || secMap) return;
    secMap = createAttackMap(el, routerTarget());
  }

  function initOverviewMap() {
    const el = document.getElementById("ov-map");
    if (!el || ovMap) return;
    ovMap = createAttackMap(el, routerTarget());
  }

  function updateMapTarget(m, target) {
    if (!m) return;
    m.target = target;
    drawAttackArcs(m);
  }

  function applyRouterTarget() {
    const t = routerTarget();
    updateMapTarget(secMap, t);
    updateMapTarget(ovMap, t);
  }

  // ── Settings ▸ Map : appearance controls (injected at runtime) ───────────
  const MAP_FX_TOGGLES = [
    ["arcs", "Attack arcs", "Curved trails from each source to the gateway"],
    ["particles", "Tracer particles", "Glowing dot that rides each arc"],
    ["pulses", "Source pulses", "Pulsing rings at attacking IP locations"],
    ["impacts", "Impact shockwaves", "Ripple at the gateway as volleys land"],
    ["sweep", "Radar sweep", "Rotating radar cone centred on the gateway"],
    ["grid", "Tactical grid", "Faint coordinate grid over the basemap"],
    ["scanlines", "Scanlines", "CRT-style scrolling scanline texture"],
    ["vignette", "Vignette", "Darkened edges for focus"],
    ["frame", "Corner brackets", "HUD framing brackets in each corner"],
    ["hud", "Threat monitor HUD", "Live counters and threat level meter"],
    ["feed", "Live attack feed", "Scrolling list of recent sources"],
    ["legend", "Severity legend", "Colour key with per-tier counts"],
  ];

  let _mapFxUiReady = false;
  function injectMapFxSettings() {
    if (_mapFxUiReady) return;
    // NB: must be scoped to .fw-pane — the subtab *button* carries the same
    // data-settings-pane attribute and appears earlier in the DOM.
    const pane = document.querySelector('.fw-pane[data-settings-pane="map"]');
    if (!pane) return;
    _mapFxUiReady = true;

    const card = document.createElement("div");
    card.className = "card mapfx-card";
    card.innerHTML = `
      <div class="card-head">
        <h2>Attack map appearance</h2>
        <span class="muted">Live preview — applies to Overview and Security ▸ Attacks</span>
      </div>
      <div class="mapfx-body">
        <div class="mapfx-row">
          <label class="mapfx-field">
            <span class="mapfx-field-label">Threat palette</span>
            <select class="tw-select" id="mapfx-palette">
              <option value="crimson">Crimson (default)</option>
              <option value="cyber">Cyber neon</option>
              <option value="matrix">Matrix</option>
              <option value="amber">Amber alert</option>
            </select>
          </label>
          <label class="mapfx-field">
            <span class="mapfx-field-label">Arc density</span>
            <select class="tw-select" id="mapfx-density">
              <option value="calm">Calm — 16 arcs</option>
              <option value="normal">Normal — 40 arcs</option>
              <option value="intense">Intense — 80 arcs</option>
            </select>
          </label>
        </div>
        <div class="mapfx-swatches" id="mapfx-swatches"></div>
        <div class="mapfx-grid" id="mapfx-toggles">
          ${MAP_FX_TOGGLES.map(([k, label, hint]) => `
            <label class="mapfx-toggle" title="${esc(hint)}">
              <input type="checkbox" data-fx="${k}">
              <span class="mapfx-switch"></span>
              <span class="mapfx-toggle-text"><b>${esc(label)}</b><em>${esc(hint)}</em></span>
            </label>`).join("")}
        </div>
        <div class="mapfx-actions">
          <button class="btn btn-sm" id="mapfx-reset" type="button">Reset to defaults</button>
          <span class="muted mapfx-saved" id="mapfx-msg"></span>
        </div>
      </div>`;
    pane.appendChild(card);

    const selPal = card.querySelector("#mapfx-palette");
    const selDen = card.querySelector("#mapfx-density");
    const msg = card.querySelector("#mapfx-msg");

    function flash(t) {
      if (!msg) return;
      msg.textContent = t;
      msg.classList.add("on");
      clearTimeout(msg._t);
      msg._t = setTimeout(() => msg.classList.remove("on"), 1400);
    }
    function paintSwatches() {
      const sw = card.querySelector("#mapfx-swatches");
      sw.innerHTML = mapPalette().map((t) =>
        `<span class="mapfx-swatch" style="--sw:${t.glow};--sw-core:${t.core}"><i></i>${esc(t.label)}</span>`
      ).join("");
    }
    function syncUi() {
      selPal.value = mapFx.palette;
      selDen.value = mapFx.density;
      card.querySelectorAll("[data-fx]").forEach((cb) => { cb.checked = !!mapFx[cb.dataset.fx]; });
      paintSwatches();
    }

    selPal.addEventListener("change", () => { mapFx.palette = selPal.value; saveMapFx(); paintSwatches(); applyMapFx(); flash("Saved"); });
    selDen.addEventListener("change", () => { mapFx.density = selDen.value; saveMapFx(); applyMapFx(); flash("Saved"); });
    card.querySelectorAll("[data-fx]").forEach((cb) => {
      cb.addEventListener("change", () => { mapFx[cb.dataset.fx] = cb.checked; saveMapFx(); applyMapFx(); flash("Saved"); });
    });
    card.querySelector("#mapfx-reset").addEventListener("click", () => {
      mapFx = Object.assign({}, MAP_FX_DEFAULTS);
      saveMapFx(); syncUi(); applyMapFx(); flash("Reset");
    });

    syncUi();
  }

  // Build the settings UI once the DOM is parsed, with a click fallback in
  // case this module is evaluated before the settings markup exists.
  document.addEventListener("visibilitychange", refreshMapAwake);
  setTimeout(injectMapFxSettings, 0);
  document.addEventListener("click", (ev) => {
    if (ev.target.closest('[data-settings-pane="map"]')) setTimeout(injectMapFxSettings, 0);
  }, true);

  // ── Security > Hits over time (TWChart stacked bars, 3.5.0) ───────────────
  // Stacked by source (firewall / CrowdSec / IDS / honeypot) from
  // GET /api/security/hits?range=live|1h|24h|7d. Spikes: a bucket at least 3x
  // the trailing median and above a small floor. Clicking a bucket of the last
  // 24 h opens Security > Timeline filtered to that bucket's time window and
  // source (the timeline's From-To filter).
  const SEC_HITS_RANGES = {
    live: { label: "Live", sub: "Last 10 minutes · 10 s buckets", ttl: 0, floor: 12 },
    "1h": { label: "1 h", sub: "Last hour · 1 min buckets", ttl: 30000, floor: 25 },
    "24h": { label: "24 h", sub: "Last 24 hours · 15 min buckets", ttl: 60000, floor: 150 },
    "7d": { label: "7 d", sub: "Last 7 days · hourly buckets", ttl: 120000, floor: 400 },
  };
  const SEC_SRC_COLOR = { fw: "--accent", cs: "--amber", ids: "--red", hp: "--green" };
  const SEC_SRC_TIMELINE = { fw: "firewall", cs: "crowdsec", ids: "suricata", hp: "canary" };
  const secHits = {
    range: SEC_HITS_RANGES[localStorage.getItem("tw.sec.range")] ? localStorage.getItem("tw.sec.range") : "live",
    hidden: new Set((localStorage.getItem("tw.sec.hidden") || "").split(",").filter(Boolean)),
    cache: {}, chart: null, busy: false, legendKey: "",
  };

  // Security "Hits" tile: hourly hits of the last 24 h (Hits over time history) + vs yesterday
  const secTrend = { at: 0, data: null };
  async function secTileTrend() {
    if (Date.now() - secTrend.at > 120000) {
      secTrend.at = Date.now();
      try { const d = await fetchJSON("/api/security/hits?range=7d"); if (d && d.ok) secTrend.data = d; } catch (_) { }
    }
    const d = secTrend.data;
    if (!d) return twTileTrend("sec-hits", null);
    const rows = (d.points || []).map((p) => [p[0], p.slice(1).reduce((a, b) => a + (b || 0), 0)]);
    const tr = twDayTrend(rows, d.now);
    if (!d.since || d.since > d.now - 2 * 86400 + 3600) tr.prev = null;   // history younger than two days
    twTileTrend("sec-hits", Object.assign(tr, { worse: "up", hint: "Hits per hour, last 24 hours (all sources)" }));
  }

  function secHitsInit() {
    const host = document.getElementById("sec-graph");
    if (!host || secHits.chart || !window.TWChart) return !!secHits.chart;
    secHits.chart = TWChart.create(host, {
      kind: "stack", label: "Security hits over time, stacked by source", empty: "Collecting hits…",
      yFormat: TWChart.fmt.count,
      tip: secHitsTip, describe: (i) => secHitsTip(i, true),
      clickable: (i) => { const d = secHits.view; return !!d && d.t[i] + d.step > Date.now() / 1000 - 86400; },
      onClick: (i, key) => {
        const d = secHits.view; if (!d) return;
        let src = key;
        if (!src) {
          const row = d.values[i];
          let best = -1;
          row.forEach((v, k) => { if (!secHits.chart.isHidden(d.keys[k].id) && (best < 0 || v > row[best])) best = k; });
          src = best >= 0 ? d.keys[best].id : null;
        }
        // exactly this bucket's time window + source
        document.dispatchEvent(new CustomEvent("tw:timeline-focus", { detail: { src: SEC_SRC_TIMELINE[src] || "", from: d.t[i], to: d.t[i] + d.step } }));
        setSecTab("timeline");
      },
    });
    host.twChart = secHits.chart;
    secHits.hidden.forEach((id) => secHits.chart.setHidden(id, true));
    const seg = document.getElementById("sec-range");
    seg.addEventListener("click", (e) => {
      const b = e.target.closest(".seg-btn[data-range]");
      if (!b || b.dataset.range === secHits.range) return;
      secHitsSetRange(b.dataset.range);
    });
    seg.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const ids = Object.keys(SEC_HITS_RANGES);
      const i = (ids.indexOf(secHits.range) + (e.key === "ArrowRight" ? 1 : ids.length - 1)) % ids.length;
      e.preventDefault();
      secHitsSetRange(ids[i]);
      seg.querySelector(`[data-range="${ids[i]}"]`).focus();
    });
    secHitsChrome();
    return true;
  }

  function secHitsSetRange(r) {
    secHits.range = r;
    try { localStorage.setItem("tw.sec.range", r); } catch (_) { }
    secHitsChrome();
    const c = secHits.cache[r];
    if (c) secHitsRender(c.data, true);
    secHitsRefresh(true);
  }

  function secHitsChrome() {
    const cfg = SEC_HITS_RANGES[secHits.range];
    document.querySelectorAll("#sec-range .seg-btn").forEach((b) => {
      const on = b.dataset.range === secHits.range;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
    });
    const sub = document.getElementById("sec-chart-sub");
    if (sub) sub.textContent = cfg.sub;
    const live = document.getElementById("sec-chart-live");
    if (live) live.hidden = secHits.range !== "live";
  }

  async function secHitsRefresh(force) {
    if (!secHitsInit()) return;
    const r = secHits.range, cfg = SEC_HITS_RANGES[r], c = secHits.cache[r];
    if (!force && c && !secHits.chart.host.offsetParent) return;      // another Security tab is open
    if (!force && c && Date.now() - c.at < cfg.ttl) { secHitsRender(c.data, false); return; }
    if (secHits.busy) return;
    secHits.busy = true;
    try {
      const d = await fetchJSON("/api/security/hits?range=" + encodeURIComponent(r));
      if (d && d.ok) {
        secHits.cache[r] = { at: Date.now(), data: d };
        if (secHits.range === r) secHitsRender(d, !c);
      }
    } catch (_) { /* keep the last chart; the page banner reports API errors */ }
    finally { secHits.busy = false; }
  }

  function secHitsRender(d, animate) {
    if (!secHits.chart) return;
    const keys = (d.sources || []).map((s) => ({
      id: s.id, label: s.label, hint: s.hint, on: s.on, color: SEC_SRC_COLOR[s.id] || "--muted",
    }));
    const values = (d.points || []).map((p) => p.slice(1));
    const t = (d.points || []).map((p) => p[0]);
    const cfg = SEC_HITS_RANGES[d.range] || SEC_HITS_RANGES.live;
    const visTotals = () => values.map((row) => row.reduce((s, v, k) => s + (secHits.hidden.has(keys[k].id) ? 0 : v), 0));
    const view = { x0: t.length ? t[0] : d.now - d.span, x1: t.length ? t[t.length - 1] + d.step : d.now, step: d.step,
                   t, keys, values, top: d.top || null, range: d.range };
    view.spikes = TWChart.math.spikes(visTotals(), { win: 12, factor: 3, floor: cfg.floor });
    secHits.view = view;
    secHits.respike = () => { view.spikes = TWChart.math.spikes(visTotals(), { win: 12, factor: 3, floor: cfg.floor }); };
    // legend: one chip per source with the range total
    const totals = keys.map((k, i) => values.reduce((s, row) => s + (row[i] || 0), 0));
    const lkey = keys.map((k, i) => k.id + k.on + k.color + totals[i]).join("|");
    const lg = document.getElementById("sec-legend");
    if (lg && lkey !== secHits.legendKey) {
      secHits.legendKey = lkey;
      TWChart.legend(lg, keys.map((k, i) => ({
        id: k.id, label: k.label, color: k.color, on: !secHits.hidden.has(k.id),
        extra: `<b>${esc(TWChart.fmt.count(totals[i]))}</b>`,
        title: k.on ? k.hint : `${k.hint} — not running on this router`,
      })), (id, on) => {
        if (on) secHits.hidden.delete(id); else secHits.hidden.add(id);
        try { localStorage.setItem("tw.sec.hidden", [...secHits.hidden].join(",")); } catch (_) { }
        secHits.respike();
        secHits.chart.setHidden(id, !on);
        secHitsSpikeAttr();
      });
      lg.querySelectorAll(".twc-chip").forEach((b, i) => b.classList.toggle("twc-off", !keys[i].on));
    }
    secHits.chart.setData(view, { animate });
    secHitsSpikeAttr();
  }

  function secHitsSpikeAttr() {
    const host = document.getElementById("sec-graph");
    if (host && secHits.view) host.dataset.spikes = secHits.view.spikes.join(",");
  }

  function secHitsTip(i, plain) {
    const d = secHits.view;
    if (!d || i < 0 || i >= d.t.length) return "";
    const row = d.values[i];
    const vis = d.keys.map((k, n) => [k, row[n]]).filter(([k]) => !secHits.chart.isHidden(k.id));
    const total = vis.reduce((s, x) => s + x[1], 0);
    const when = TWChart.fmt.span(d.t[i], d.step);
    const top = d.top && d.top[i];
    const spike = d.spikes.indexOf(i) >= 0;
    if (plain) {
      return `${when}: ${formatNumber(total)} hits. ` + vis.map(([k, v]) => `${k.label} ${formatNumber(v)}`).join(", ") +
        (top ? `. Top source ${top[0]}${top[2] ? " (" + top[2] + ")" : ""}` : "") + (spike ? ". Spike." : "");
    }
    const rows = vis.filter(([, v]) => v > 0).map(([k, v]) =>
      `<div class="twc-tip-row"><i style="--c:var(${esc(k.color)})"></i><span>${esc(k.label)}</span><b>${esc(formatNumber(v))}</b></div>`).join("");
    const clickable = d.t[i] + d.step > Date.now() / 1000 - 86400;
    return `<div class="twc-tip-h">${esc(when)}</div>` +
      `<div class="twc-tip-total"><b>${esc(formatNumber(total))}</b> hit${total === 1 ? "" : "s"}${spike ? ' <span class="twc-tip-spike">spike</span>' : ""}</div>` +
      rows +
      (top ? `<div class="twc-tip-top">Top source <span class="mono">${esc(top[0])}</span>${top[1] && top[1] !== "??" ? " " + flagEmoji(top[1]) : ""}${top[2] ? " " + esc(top[2]) : ""} · ${esc(formatNumber(top[3]))}</div>` : "") +
      (clickable && total ? '<div class="twc-tip-hint">Click to see these events in the timeline</div>' : "");
  }

  // Top Attackers header: the auto-ban switch, threshold and 24 h counter.
  // Off, it shows what it would have banned ("preview") so the admin can
  // judge the threshold before switching it on.
  function renderAutoban(ab) {
    const chip = els.secAutobanChip;
    if (!ab || ab.error || typeof ab.enabled !== "boolean") {
      chip.hidden = true;
      els.secAutoban.disabled = els.secAutobanThreshold.disabled = true;
      return;
    }
    const admin = isAdminUser();
    els.secAutoban.disabled = els.secAutobanThreshold.disabled = !admin || state.secAutobanSaving;
    if (!state.secAutobanSaving) els.secAutoban.checked = ab.enabled;
    if (document.activeElement !== els.secAutobanThreshold) els.secAutobanThreshold.value = ab.threshold;
    els.secAutobanThreshold.min = ab.threshold_min || 10;
    els.secAutobanThreshold.max = ab.threshold_max || 1000;
    const n = ab.enabled ? ab.banned_24h : ab.would_24h;
    chip.textContent = ab.enabled ? `Auto-banned ${formatNumber(n)} / 24 h` : `Off · would ban ${formatNumber(n)}`;
    const verb = { banned: "banned", would: "would ban", spared: "spared", failed: "failed", known: "already banned" };
    const lines = (ab.recent || []).slice(0, 10).map((a) =>
      `${formatTime(a.ts)}  ${a.target}  ${verb[a.action] || a.action}: ${a.why}`);
    chip.title = (ab.enabled
      ? `Auto-ban on: ${ab.threshold} hits in 24 h or ${ab.threshold} ports in 60 min → 90-day local ban.`
      : `Auto-ban off. Sources that reached ${ab.threshold} hits / 24 h or ports / h in the last 24 h (not banned).`)
      + (lines.length ? "\n\n" + lines.join("\n") : "\n\nNone in the last 24 h.");
    chip.hidden = !ab.enabled && !n;
    // the chip is hidden on the smallest phones: the switch's tooltip carries the count too
    const field = els.secAutoban.closest(".sec-ab-toggle");
    if (field) {
      if (field.dataset.baseTitle === undefined) field.dataset.baseTitle = field.title;
      field.title = field.dataset.baseTitle + (chip.hidden ? "" : "\n\n" + chip.textContent);
    }
  }

  async function saveAutoban(body) {
    state.secAutobanSaving = true;
    els.secAutoban.disabled = els.secAutobanThreshold.disabled = true;
    try {
      const r = await postJSON("/api/security/autoban", body);
      const ab = r.autoban || {};
      setSecBanStatus("enabled" in body
        ? (ab.enabled ? `Auto-ban on (${ab.threshold}).` : "Auto-ban off.")
        : `Auto-ban threshold ${ab.threshold}.`);
      state.secAutobanSaving = false;
      renderAutoban(ab);
    } catch (err) {
      state.secAutobanSaving = false;
      setSecBanStatus(`Auto-ban: ${err.message}`);
      refreshSecurity();
    }
  }

  function renderSecurity(d) {
    if (!d.ok) {
      showBanner(true, d.error || "Security stats unavailable");
      return;
    }
    renderAutoban(d.autoban);
    const st = d.stats || {};
    els.secHits.textContent = formatNumber(st.hits);
    secTileTrend();
    els.secIps.textContent = formatNumber(st.unique_ips);
    els.secCountries.textContent = formatNumber(st.countries);
    els.secRate.textContent = st.hits_1m != null ? `${formatNumber(st.hits_1m)} / min` : "—";
    els.secGeoHint.textContent = d.geo_db.hint || `${formatNumber(st.unique_ips)} sources · last hit ${formatRelative(st.last_event)}`;

    renderAttackMap(secMap, d.by_ip || [], false, d.countries || []);

    const countries = d.countries || [];
    const cTotal = countries.reduce((s, c) => s + c.count, 0) || 1;
    const cMax   = countries[0] ? countries[0].count : 1;
    const cChip  = document.getElementById("sec-countries-chip");
    if (cChip) cChip.textContent = `${formatNumber(countries.length)} ${countries.length === 1 ? "country" : "countries"}`;

    // Colour ramp for rank: top 3 get distinct colours, rest fade through amber→muted
    const RANK_COLORS = ["#f85149", "#ffa657", "#d29922"];
    function rankColor(idx) {
      if (idx < 3) return RANK_COLORS[idx];
      const t = Math.min((idx - 3) / 12, 1);
      // fade from amber to muted
      return `color-mix(in srgb, var(--amber) ${Math.round((1-t)*60)}%, var(--muted))`;
    }

    const buildCountryRow = (c, idx) => {
      const pct     = Math.round(c.count / cMax * 100);
      const sharePct = ((c.count / cTotal) * 100).toFixed(1);
      const color   = rankColor(idx);
      const iso     = (c.iso && c.iso !== "??") ? c.iso.toUpperCase() : "—";
      return `
      <tr class="country-row">
        <td>
          <div class="country-cell">
            <span class="country-rank" style="color:${color}">#${idx + 1}</span>
            <span class="country-iso-badge" style="--cc:${color}">${esc(iso)}</span>
            <span class="country-name"${iso === "—" ? ' title="No location found for these addresses in the GeoIP database"' : ""}>${esc(!c.name || c.name === "??" ? "Unknown" : c.name)}</span>
          </div>
        </td>
        <td>
          <div class="country-bar-wrap">
            <div class="country-bar-fill" style="width:${pct}%;background:${color}"></div>
          </div>
        </td>
        <td class="country-hits">${formatNumber(c.count)}</td>
        <td class="country-share">${sharePct}%</td>
      </tr>`;
    };

    els.secCountriesBody.innerHTML = countries.map(buildCountryRow).join("");
    // Full list lives inline now (the row-cap toggle shows 25 / expands);
    // the countries modal popup is retired.
    document.getElementById("sec-countries-more-wrap").hidden = true;

    const byIp = d.by_ip || [];
    const ipMax = byIp[0] ? byIp[0].count : 1;
    // While the first availability probe is in flight, render the ban buttons
    // anyway. They used to stay empty until the 15s security poll ran, which
    // made Top Attackers look like it had no actions for several seconds.
    const csUp = state.secCrowdsecUp !== false;
    const iChip = document.getElementById("sec-ips-chip");
    if (iChip) iChip.textContent = `${formatNumber(byIp.length)} sources`;

    // Threat level derived from hit-count percentile
    function threatLevel(count) {
      const pct = count / ipMax;
      if (pct >= 0.5) return "HIGH";
      if (pct >= 0.15) return "MED";
      return "LOW";
    }
    function threatBadge(count, banned) {
      if (banned) return '<span class="ip-threat ip-threat-banned">BANNED</span>';
      const lvl = threatLevel(count);
      return `<span class="ip-threat ip-threat-${lvl.toLowerCase()}">${lvl}</span>`;
    }
    const IP_COPY_SVG = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>`;
    const IP_DONE_SVG = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><path d="M20 6 9 17l-5-5"/></svg>`;
    const REPORT_SVG = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="M3 12h18"/><path d="M12 3c2.5 2.7 3.8 5.7 3.8 9s-1.3 6.3-3.8 9c-2.5-2.7-3.8-5.7-3.8-9S9.5 5.7 12 3Z"/></svg>`;

    // How recently an attacker was last seen is the difference between a live
    // problem and history, so the column is weighted rather than uniformly muted.
    function recencyClass(ts) {
      if (!ts) return "";
      const age = Date.now() / 1000 - ts;
      if (age < 300) return "fresh";
      if (age < 3600) return "recent";
      if (age > 86400) return "stale";
      return "";
    }

    // The address is the row's identifier, so it is rendered as plain
    // monospace that aligns down the column rather than as a coloured pill.
    // Severity is carried once, by the threat badge plus the row rail.
    //
    // A full IPv6 address is 39 chars and would otherwise dictate the width
    // of the whole column (measured: 329px vs 126px for v4), so the middle
    // is elided. The complete value is kept in data-copy, the row's data-ip
    // and the title, so copy / hover / ban all still use the real address.
    const IP_SHORT_MAX = 24;
    function shortenIp(ip) {
      if (!ip || ip.length <= IP_SHORT_MAX || ip.indexOf(":") === -1) return ip;
      return ip.slice(0, 13) + "\u2026" + ip.slice(-8);
    }
    function ipAddr(ip) {
      const short = shortenIp(ip);
      const attr  = short !== ip ? ` title="${esc(ip)}"` : "";
      return `<span class="atk-ip">` +
        `<span class="atk-ip-addr"${attr}>${esc(short)}</span>` +
        `<button class="ip-copy-btn" title="Copy IP" data-copy="${esc(ip)}">${IP_COPY_SVG}</button>` +
        `</span>`;
    }

    // tuxwall.org community info button — links to the per-IP report card.
    // The colour comes from the router's own copy of the community list
    // (entry.community in /api/security, medium+ only, like auto-import):
    // medium=yellow, high=red, critical=purple, not listed = muted. The
    // browser never asks tuxwall.org about an address (3.5.3).
    const COMMUNITY_SEV = ["medium", "high", "critical"];

    function communityTitle(sev) {
      if (sev === "none")    return "Not on the community ban list — open tuxwall.org report card";
      if (sev === "unknown") return "Community list not downloaded yet — open tuxwall.org report card";
      return `Community severity: ${sev.toUpperCase()} — open tuxwall.org report card`;
    }

    function communityBadge(entry) {
      const safe = esc(entry.ip);
      const raw = String(entry.community || "");
      const sev = COMMUNITY_SEV.includes(raw) ? raw : (raw === "none" ? "none" : "unknown");
      return `<a class="act-btn act-report com-badge com-sev-${sev}" href="https://tuxwall.org/ip/${safe}" target="_blank" rel="noopener noreferrer" data-cip="${safe}" title="${esc(communityTitle(sev))}" aria-label="Community report for ${safe}">${REPORT_SVG}</a>`;
    }

    // Build a full <tr> string for a given IP entry
    function buildIpRow(i) {
      const banned    = state.secBannedIps.has(i.ip);
      const pct       = Math.round(i.count / ipMax * 100);
      const firstSeen = i.first ? new Date(i.first * 1000).toLocaleDateString() : "—";
      const lastSeen  = i.last  ? new Date(i.last  * 1000).toLocaleString()     : "—";
      const location  = [i.city, i.country].filter(Boolean).join(", ") || "Unknown";
      const banBtn    = csUp
        ? (banned
            ? actBtn("active", "Remove CrowdSec ban", `data-ip="${esc(i.ip)}"`, "sec-unban")
            : actBtn("ban", "Ban via CrowdSec", `data-ip="${esc(i.ip)}"`, "sec-ban act-danger"))
        : "";
      const abuseBtn = communityBadge(i);
      return `<tr class="ip-row" data-ip="${esc(i.ip)}"
          data-location="${esc(location)}"
          data-port="${esc(i.port || "—")}"
          data-first="${esc(firstSeen)}"
          data-last="${esc(lastSeen)}"
          data-count="${i.count}"
          data-pct="${pct}"
          data-banned="${banned}"
          data-threat="${banned ? "banned" : threatLevel(i.count).toLowerCase()}">
        <td>${ipAddr(i.ip)}</td>
        <td>${threatBadge(i.count, banned)}</td>
        <td>${flagEmoji(i.iso)} <span class="ip-location">${esc(location)}</span>
            <span class="ip-isp muted" id="isp-${esc(i.ip).replace(/\./g,'-')}"></span></td>
        <td class="atk-port">${i.port ? `<span class="port-chip">:${esc(i.port)}</span>` : '<span class="muted">—</span>'}</td>
        <td class="atk-hits"><b>${formatNumber(i.count)}</b>
            <div class="bar"><div class="bar-fill bar-fill-err" style="width:${pct}%"></div></div></td>
        <td class="atk-last ${recencyClass(i.last)}" title="${esc(lastSeen)}">${i.last ? esc(formatRelative(i.last)) : '<span class="muted">—</span>'}</td>
        <td class="td-right"><div class="svc-actions">${banBtn}${abuseBtn}</div></td>
      </tr>`;
    }

    // Keyed diff update — only touch rows that changed, never flash the whole table
    function diffIpTable(tbody, entries, limit) {
      const slice      = entries.slice(0, limit);
      const newIps     = slice.map(i => i.ip);
      const newMap     = Object.fromEntries(slice.map(i => [i.ip, i]));
      const existingRows = Array.from(tbody.querySelectorAll("tr[data-ip]"));
      const existingIps  = existingRows.map(r => r.dataset.ip);

      // Remove rows no longer in the list
      existingRows.forEach(r => {
        if (!newMap[r.dataset.ip]) r.remove();
      });

      // Insert / update rows in order
      newIps.forEach((ip, idx) => {
        const entry      = newMap[ip];
        const banned     = state.secBannedIps.has(ip);
        const pct        = Math.round(entry.count / ipMax * 100);
        let   row        = tbody.querySelector(`tr[data-ip="${CSS.escape(ip)}"]`);
        const isNew      = !row;

        if (isNew) {
          // Brand-new IP — insert a fresh row
          const tmp = document.createElement("tbody");
          tmp.innerHTML = buildIpRow(entry);
          row = tmp.firstElementChild;
          row.classList.add("ip-row-new");
          setTimeout(() => row.classList.remove("ip-row-new"), 600);
        } else {
          // Existing row — update only the cells that change frequently
          // (threat badge, hit count, bar, ban button — NOT the ISP span)
          const cells      = row.cells;
          const curBanned  = row.dataset.banned === "true";
          const countChanged = row.dataset.count !== String(entry.count);
          const bannedChanged = curBanned !== banned;

          // Update cells that change on each refresh
          if (countChanged || bannedChanged) {
            // Row severity rail (replaces the old IP pill colour)
            row.dataset.threat = banned ? "banned" : threatLevel(entry.count).toLowerCase();
            // Threat badge
            if (cells[1]) cells[1].innerHTML = threatBadge(entry.count, banned);
            // Hit count + share bar now share one cell (index 4)
            if (cells[4]) cells[4].innerHTML =
              `<b>${formatNumber(entry.count)}</b>` +
              `<div class="bar"><div class="bar-fill bar-fill-err" style="width:${pct}%"></div></div>`;
            // Update data attrs
            row.dataset.count  = entry.count;
            row.dataset.pct    = pct;
            row.dataset.banned = banned;
          }
          // Relative timestamps go stale on their own, so this one is
          // refreshed unconditionally rather than only when the count moves.
          if (cells[5] && entry.last) {
            cells[5].textContent = formatRelative(entry.last);
            cells[5].title = new Date(entry.last * 1000).toLocaleString();
            cells[5].className = "atk-last " + recencyClass(entry.last);
          }
          // Always rebuild the actions cell — csUp may have changed since first render,
          // and this is just buttons so there's no flicker risk
          if (cells[6]) {
            const abuseBtn = communityBadge(entry);
            const banBtn = csUp
              ? (banned
                  ? actBtn("active", "Remove CrowdSec ban", `data-ip="${esc(entry.ip)}"`, "sec-unban")
                  : actBtn("ban", "Ban via CrowdSec", `data-ip="${esc(entry.ip)}"`, "sec-ban act-danger"))
              : "";
            cells[6].innerHTML = `<div class="svc-actions">${banBtn}${abuseBtn}</div>`;
          }
        }

        // Ensure correct DOM order
        const sibling = tbody.children[idx];
        if (sibling !== row) tbody.insertBefore(row, sibling || null);

        // Wire up copy button if new row
        if (isNew) {
          const copyBtn = row.querySelector(".ip-copy-btn");
          if (copyBtn) {
            copyBtn.addEventListener("click", (e) => {
              e.stopPropagation();
              navigator.clipboard.writeText(copyBtn.dataset.copy).then(() => {
                copyBtn.innerHTML = IP_DONE_SVG;
                copyBtn.classList.add("copied");
                setTimeout(() => {
                  copyBtn.innerHTML = IP_COPY_SVG;
                  copyBtn.classList.remove("copied");
                }, 1200);
              });
            });
          }
          attachIpRowHover(row);
        }
      });

      // If table was empty placeholder, clear it
      const placeholder = tbody.querySelector("td[colspan]");
      if (placeholder && newIps.length) placeholder.closest("tr")?.remove();
    }

    // Attach hover card to a single row (called once per row, on insert)
    function attachIpRowHover(row) {
      const hoverCard = document.getElementById("ip-hover-card");
      const ipCell = row.querySelector("td:first-child");
      if (!ipCell) return;
      
      ipCell.addEventListener("mouseenter", (e) => {
        const ispEl = document.getElementById("isp-" + row.dataset.ip.replace(/\./g, "-"));
        const isp   = ispEl ? ispEl.textContent.replace(/^·\s*/, "").trim() : "";
        hoverCard.innerHTML = `
          <div class="iph-ip mono">${esc(row.dataset.ip)}</div>
          <div class="iph-row"><span class="iph-label">Location</span><span>${esc(row.dataset.location)}</span></div>
          ${isp ? `<div class="iph-row"><span class="iph-label">ISP</span><span>${esc(isp)}</span></div>` : ""}
          <div class="iph-row"><span class="iph-label">Top Port</span><span class="mono">${esc(row.dataset.port)}</span></div>
          <div class="iph-row"><span class="iph-label">Hits</span><span>${esc(row.dataset.count)} <span class="muted">(${esc(row.dataset.pct)}% of max)</span></span></div>
          <div class="iph-row"><span class="iph-label">First seen</span><span>${esc(row.dataset.first)}</span></div>
          <div class="iph-row"><span class="iph-label">Last seen</span><span>${esc(row.dataset.last)}</span></div>
          <div class="iph-row"><span class="iph-label">CrowdSec</span>
            <span style="color:${row.dataset.banned==='true'?'var(--red)':'var(--green)'}">
              ${row.dataset.banned === "true" ? "Banned ✓" : "Not banned"}
            </span></div>`;
        hoverCard.hidden = false;
        positionHoverCard(e);
      });
      ipCell.addEventListener("mousemove", positionHoverCard);
      ipCell.addEventListener("mouseleave", () => { hoverCard.hidden = true; });
    }

    // Run the diff update
    const newIps = byIp.map(i => i.ip);
    const prevIps = Array.from(els.secIpsBody.querySelectorAll("tr[data-ip]")).map(r => r.dataset.ip);
    diffIpTable(els.secIpsBody, byIp, byIp.length);

    // Server-side ISP (DB-IP ASN) is available directly in the snapshot —
    // fill the spans immediately instead of waiting on ip-api.com.
    byIp.forEach((i) => {
      if (i.isp) {
        const el = document.getElementById("isp-" + i.ip.replace(/\./g, "-"));
        if (el && !el.textContent) el.textContent = i.isp;
      }
    });

    // Only fetch ISP info for IPs that are new to the table
    const brandNewIps = byIp.filter(i => !prevIps.includes(i.ip));
    if (brandNewIps.length) fetchIspInfo(brandNewIps, "sec-ips");

    // Full list lives inline now (the row-cap toggle shows 25 / expands);
    // the attackers modal popup is retired.
    document.getElementById("sec-ips-more-wrap").hidden = true;

    // (Recent Hits table replaced by Traffic Monitor)

    secHitsRefresh(false);
  }

  async function refreshSecurity() {
    try {
      const data = await fetchJSON("/api/security");
      renderSecurity(data);
    } catch (err) {
      showBanner(true, "Security stats error: " + err.message);
    }
  }

  function renderSuricata(d) {
    if (!d.ok) {
      showBanner(true, d.error || "Suricata data unavailable");
      return;
    }
    if (!d.enabled) {
      els.secSuricataHint.textContent = "not running";
      els.secSuricataBody.innerHTML =
        `<tr><td colspan="6" class="empty">${esc(d.hint || "Suricata not available.")}</td></tr>`;
      return;
    }
    const alerts = d.alerts || [];
    const counts = { HIGH: 0, MEDIUM: 0, LOW: 0 };
    alerts.forEach((a) => { if (counts[a.severity] != null) counts[a.severity]++; });
    const sev = counts[state.suricataSev] != null ? state.suricataSev : "HIGH";
    state.suricataSev = sev;
    els.secSuricataTabs.querySelectorAll(".seg-btn").forEach((b) => {
      const key = (b.dataset.sev || "").toLowerCase();
      b.classList.toggle("active", b.dataset.sev === sev);
      const c = b.querySelector(".seg-count");
      if (c && counts[b.dataset.sev] != null) c.textContent = formatNumber(counts[b.dataset.sev]);
    });
    els.secSuricataHint.textContent = `${formatNumber(d.count_24h)} alerts in last 24h`;
    const shown = alerts.filter((a) => a.severity === sev);
    state.suricataShown = shown;
    // "Suppress rule" (admin; scripts/suricata-suppress.js): network-wide or
    // for the LAN device of the alert (its private address, if any)
    const canSuppress = isAdminUser() && !!window.twSuricataSuppress;
    els.secSuricataBody.innerHTML = shown.map((a, i) => `
      <tr>
        <td class="mono">${formatTime(a.ts)}</td>
        <td><b>${esc(a.sig)}</b>${a.sid ? `<br><span class="muted mono">SID ${esc(a.sid)}</span>` : ""}</td>
        <td><span class="badge sev-${esc(a.severity)}">${esc(a.severity)}</span></td>
        <td class="mono">${esc(a.src)}${a.sport ? ":" + esc(a.sport) : ""}</td>
        <td class="mono">${esc(a.dst)}${a.dport ? ":" + esc(a.dport) : ""}</td>
        <td class="td-right">${canSuppress && a.sid ? `<button class="btn btn-sm btn-ghost" type="button" data-sur-suppress="${i}" title="Stop Suricata raising this alert (network-wide or for one device)">Suppress rule</button>` : ""}</td>
      </tr>`).join("")
      || `<tr><td colspan="6" class="empty">No ${esc(sev)} alerts in the last 24h.</td></tr>`;
  }

  // The LAN device of an alert: a known device (inventory) holding the source
  // or destination address, else a private address on either side.
  function suricataLanSide(a) {
    const holds = (d, ip) => !!ip && [...(d.current_ips || []), ...(d.ips || []), ...(d.ipv6 || [])].includes(ip);
    for (const ip of [a.src, a.dst]) {
      const d = (state.devices || []).find((x) => holds(x, ip));
      if (d) {
        return { ip, device: d.id, device_name: d.name || d.mac || d.id,
          addrs: (d.current_ips || []).filter((x) => !String(x).includes("/")) };
      }
    }
    const priv = (ip) => /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd][0-9a-f]{2}:)/i.test(String(ip || ""));
    const ip = priv(a.src) ? a.src : priv(a.dst) ? a.dst : "";
    return ip ? { ip, addrs: [ip] } : {};
  }

  document.addEventListener("click", (e) => {
    const b = e.target.closest && e.target.closest("[data-sur-suppress]");
    if (!b || !window.twSuricataSuppress) return;
    const a = (state.suricataShown || [])[Number(b.dataset.surSuppress)];
    if (!a) return;
    window.twSuricataSuppress.open(Object.assign({ sid: a.sid, sig: a.sig, category: a.category, severity: a.severity },
      suricataLanSide(a)));
  });

  async function refreshSuricata() {
    try {
      const data = await fetchJSON("/api/security/suricata");
      renderSuricata(data);
    } catch (err) {
      showBanner(true, "Suricata error: " + err.message);
    }
  }
  window.twRefreshSuricata = refreshSuricata;

  function renderZeek(d) {
    if (!d.ok) {
      showBanner(true, d.error || "Zeek data unavailable");
      return;
    }
    if (!d.enabled) {
      els.secZeekHint.textContent = "not running";
      els.secZeekBody.innerHTML =
        `<tr><td colspan="5" class="empty">${esc(d.hint || "Zeek not available.")}</td></tr>`;
      return;
    }
    const notices = d.notices || [];
    els.secZeekHint.textContent = notices.length
      ? `${formatNumber(d.count_24h)} notices in last 24h`
      : "no notices in last 24h";
    els.secZeekBody.innerHTML = notices.map((n) => `
      <tr>
        <td class="mono">${formatTime(n.ts)}</td>
        <td><span class="badge sev-LOW">${esc(n.note)}</span></td>
        <td>${esc(n.msg || "—")}</td>
        <td class="mono">${esc(n.src)}${n.sport ? ":" + esc(n.sport) : ""}</td>
        <td class="mono">${esc(n.dst)}${n.dport ? ":" + esc(n.dport) : ""}</td>
      </tr>`).join("")
      || `<tr><td colspan="5" class="empty">No Zeek notices in the last 24h — normal for a quiet network.</td></tr>`;
    // the per-device outbound profile (d.devices) moved into the device panel on Clients (devices.js)
  }

  async function refreshZeek() {
    try {
      const data = await fetchJSON("/api/security/zeek");
      renderZeek(data);
    } catch (err) {
      showBanner(true, "Zeek error: " + err.message);
    }
  }

  function renderZeekQuic(d) {
    if (!d.ok) {
      showBanner(true, d.error || "Zeek QUIC data unavailable");
      return;
    }
    if (!d.enabled) {
      els.secQuicHint.textContent = "no QUIC traffic seen yet";
      els.secQuicBody.innerHTML =
        `<tr><td colspan="5" class="empty">${esc(d.hint || "—")}</td></tr>`;
      return;
    }
    const flows = d.flows || [];
    els.secQuicHint.textContent = flows.length
      ? `${formatNumber(d.count_1h)} QUIC flows · last hour`
      : "no QUIC flows in last hour";
    els.secQuicBody.innerHTML = flows.map((f) => {
      const port = String(f.port || "");
      const odd = !f.sni && port !== "443";
      return `
      <tr>
        <td class="mono">${formatTime(f.ts)}</td>
        <td class="mono">${esc(f.device)}</td>
        <td class="mono">${esc(f.peer)}${port ? ":" + esc(port) : ""}</td>
        <td>${esc(f.version || "—")}</td>
        <td class="mono">${odd ? "<b>— (anonymous)</b>" : esc(f.sni || "—")}</td>
      </tr>`; }).join("")
      || `<tr><td colspan="5" class="empty">No QUIC flows in the last hour.</td></tr>`;
  }

  async function refreshZeekQuic() {
    try {
      const data = await fetchJSON("/api/security/zeek/quic");
      renderZeekQuic(data);
    } catch (err) {
      showBanner(true, "Zeek QUIC error: " + err.message);
    }
  }

  let aidePollTimer = null;

  function renderAide(d) {
    if (!d.ok) {
      showBanner(true, d.error || "AIDE data unavailable");
      return;
    }
    if (!d.enabled) {
      els.secAideHint.textContent = "not installed";
      els.secAideSummary.textContent = d.hint || "";
      els.secAideBody.innerHTML =
        `<tr><td colspan="2" class="empty">${esc(d.hint || "AIDE not available.")}</td></tr>`;
      return;
    }
    const st = d.state || {};
    const db = d.db;
    const nightly = d.nightly || {};
    const dbBits = db ? `baseline ${formatTime(db.mtime)}` : "no baseline database";

    if (st.running) {
      const mins = st.started_at ? Math.max(0, Math.round((Date.now() / 1000 - st.started_at) / 60)) : 0;
      els.secAideHint.textContent = `running ${st.op}… ${mins} min`;
      els.secAideSummary.textContent = "Full scan in progress (about 25 min on this system). This page will update automatically.";
      els.secAideBody.innerHTML =
        `<tr><td colspan="2" class="empty">AIDE ${esc(st.op)} running since ${formatTime(st.started_at)}…</td></tr>`;
      if (!aidePollTimer) aidePollTimer = setInterval(async () => {
        try {
          const data = await fetchJSON("/api/security/aide");
          if (!(data.state || {}).running) {
            clearInterval(aidePollTimer);
            aidePollTimer = null;
          }
          renderAide(data);
        } catch (err) { /* transient */ }
      }, 10000);
    } else {
      if (aidePollTimer) { clearInterval(aidePollTimer); aidePollTimer = null; }
      const nightBits = nightly.enabled
        ? `nightly check on${(nightly.last && nightly.last.summary) && nightly.last.summary.total != null ? ` · last: ${formatNumber(nightly.last.summary.total)} entries` : ""}`
        : "nightly check off";
      els.secAideHint.textContent = `v${d.version || "?"} · ${dbBits} · ${nightBits}`;

      const summary = st.summary;
      const changes = st.changes || [];
      if (st.error) {
        els.secAideSummary.textContent = "Last run error: " + st.error;
      } else if (summary && (summary.added != null || summary.removed != null || summary.changed != null)) {
        els.secAideSummary.textContent = `Last ${st.op || "check"}: ${formatNumber(summary.added || 0)} added · ${formatNumber(summary.removed || 0)} removed · ${formatNumber(summary.changed || 0)} changed — ${summary.added || summary.removed || summary.changed ? "review below" : "system clean"}`;
      } else {
        const last = nightly.last;
        els.secAideSummary.textContent = last && last.summary && (last.summary.added != null || last.summary.changed != null || last.summary.removed != null)
          ? `Nightly result: ${formatNumber(last.summary.added || 0)} added · ${formatNumber(last.summary.removed || 0)} removed · ${formatNumber(last.summary.changed || 0)} changed`
          : "No check results yet — run a check (takes ~25 min).";
      }
      const source = (changes.length ? changes : ((nightly.last || {}).changes || []));
      els.secAideBody.innerHTML = source.map((c) => {
        const badge = c.type === "added" ? "sev-HIGH" : (c.type === "changed" ? "sev-MEDIUM" : "sev-LOW");
        return `<tr><td><span class="badge ${badge}">${esc(c.type)}</span></td><td class="mono">${esc(c.path)}</td></tr>`;
      }).join("")
      || `<tr><td colspan="2" class="empty">No file changes detected since the baseline.</td></tr>`;
    }
    els.secAideRun.disabled = !!st.running;
    els.secAideUpdate.disabled = !!st.running;
  }

  async function refreshAide() {
    try {
      const data = await fetchJSON("/api/security/aide");
      renderAide(data);
    } catch (err) {
      showBanner(true, "AIDE error: " + err.message);
    }
  }

  function setSecTab(pane) {
    document.querySelectorAll("#sec-subtabs .fw-subtab").forEach((b) =>
      b.classList.toggle("active", b.dataset.secPane === pane));
    document.querySelectorAll("#view-security .fw-pane[data-sec-pane]").forEach((p) => {
      p.hidden = p.dataset.secPane !== pane;
    });
    if (pane === "tripwire") refreshTripwire();
    if (pane === "deception") refreshDeceptionIfVisible();
  }

  // Deception data (honeypot + canary) is only fetched while its sub-pane
  // is on screen; it used to be polled on every Security sub-pane.
  function refreshDeceptionIfVisible() {
    const pane = document.querySelector('#view-security .fw-pane[data-sec-pane="deception"]');
    if (!pane || pane.hidden || state.activeView !== "security") return;
    refreshHoneypot();
    refreshCanary();
    refreshDecSummary();
    if (window.twCommunitySettings) window.twCommunitySettings.refresh(10000);
  }
  document.querySelectorAll("#sec-subtabs .fw-subtab").forEach((btn) => {
    btn.addEventListener("click", () => setSecTab(btn.dataset.secPane));
  });

  function bindAideActions() {
    els.secAideRun.addEventListener("click", async () => {
      try {
        await postJSON("/api/security/aide/check", {});
        await refreshAide();
      } catch (err) {
        showBanner(true, "AIDE check: " + err.message);
      }
    });
    els.secAideUpdate.addEventListener("click", async () => {
      if (!(await window.twConfirm("Re-baseline the AIDE database? This records every current file state as trusted — only do this after reviewing changes or intentional upgrades (~25 min)."))) return;
      try {
        await postJSON("/api/security/aide/update", {});
        await refreshAide();
      } catch (err) {
        showBanner(true, "AIDE update: " + err.message);
      }
    });
  }

  // ---- Security ▸ Deception (phase 4, Nov 19) ---------------------------------
  // Status cards, community settings (shared module, community-settings.js),
  // honeypot + canary cards and the sources / event-log card. Everything is
  // fetched only while the Deception pane is on screen.
  const DEC_PORT_SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https",
    445: "smb", 993: "imaps", 1433: "mssql", 1883: "mqtt", 2323: "telnet-alt",
    3306: "mysql", 3389: "rdp", 5060: "sip", 5432: "postgres", 5555: "adb",
    5900: "vnc", 6379: "redis", 8080: "http-alt", 8443: "https-alt",
    9200: "elastic", 11211: "memcached", 27017: "mongodb",
  };
  const DEC_TONES = ["blue", "green", "amber", "red", "purple", "teal"];
  const dec = { honey: null, honeyErr: "", canary: null, canaryErr: "", summary: null, community: null, announced: "" };
  let decFormDirty = false;

  function decStat(key, value, sub, tone, title) {
    const v = document.getElementById("dec-st-" + key);
    const s = document.getElementById("dec-st-" + key + "-sub");
    const card = document.getElementById("dec-st-" + key + "-card");
    if (v) v.textContent = value;
    if (s) s.textContent = sub || "";
    if (card) {
      if (tone) {
        DEC_TONES.forEach((t) => card.classList.toggle("stat-c-" + t, t === tone));
        card.dataset.tone = tone;
      }
      card.title = title || (sub ? value + " — " + sub : value);
    }
  }

  function decAgo(ts) {
    if (!ts) return "never";
    const d = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (d < 60) return "just now";
    if (d < 3600) return `${Math.floor(d / 60)} min ago`;
    if (d < 86400) return `${Math.floor(d / 3600)} h ago`;
    return `${Math.floor(d / 86400)} d ago`;
  }

  function decPortChips(ports, live, label) {
    const list = (ports || []).map((p) => parseInt(p, 10)).filter((p) => p > 0).slice(0, 16);
    if (!list.length) return "";
    const chips = list.map((p) => {
      const on = live === true || (live instanceof Set && live.has(p));
      const svc = DEC_PORT_SERVICES[p] || "custom";
      return `<span class="dec-chip${on ? "" : " is-off"}" title="${on ? "listening" : "not listening"}"><b>${p}</b><span class="dec-chip-svc">${esc(svc)}</span></span>`;
    }).join("");
    return `<span class="dec-chips-label">${esc(label)}</span>${chips}`;
  }

  function decMetaHtml(items) {
    return items
      .filter(Boolean)
      .map(([k, v, kind]) => `<span class="dec-meta-item"${kind ? ` data-kind="${esc(kind)}"` : ""}>${esc(k)} <b>${esc(String(v))}</b></span>`)
      .join("");
  }

  // honeypot state in one word: "on" | "down" | "off" | "unknown"

  // What the honeypot waits for (3.6.0; st.waiting_for from /api/honeypot - older APIs: the WAN)
  function honeyWaitText(st) {
    switch (st && st.waiting_for) {
      case "port": return { short: "for a free port",
        long: "Waiting for a free port — another program holds the honeypot ports; starts by itself once one is free" };
      case "ports": return { short: "for valid ports",
        long: "Waiting — no valid port in the honeypot settings; set the ports on the honeypot card" };
      case "other": return { short: "retrying the start",
        long: "Waiting — the start failed; retrying every 15 s" };
      case "trap": return { short: "for the trap service",
        long: "Waiting for the trap service (tuxwall-trap) — the ports stay closed until it runs; starts by itself" };
      default: return { short: "for a WAN address",
        long: "Waiting for the WAN address — starts by itself once the WAN has one" };
    }
  }
  function decHoneyState() {
    const d = dec.honey;
    if (!d) return "unknown";
    const conf = d.conf || {};
    const st = d.state || {};
    if (st.listening) return "on";
    if (conf.enabled && st.waiting_for_wan) return "waiting";   // 3.6.0: retrying (see honeyWaitText for why)
    return conf.enabled ? "down" : "off";
  }

  function decCanaryListening(c) {
    const mods = (c && c.modules) || [];
    if (!c || !c.active) return { n: 0, of: mods.length, set: new Set() };
    if (!Array.isArray(c.listening_ports)) {
      return { n: mods.length, of: mods.length, set: new Set(mods.map((m) => parseInt(m.port, 10))), unknown: true };
    }
    const set = new Set(c.listening_ports.map((p) => parseInt(p, 10)));
    return { n: mods.filter((m) => set.has(parseInt(m.port, 10))).length, of: mods.length, set };
  }

  function renderDecStats() {
    const h = dec.honey;
    const st = (h && h.state) || {};
    const conf = (h && h.conf) || {};
    const c = dec.canary;
    // 1. trapped now / 24 h catches
    if (h) {
      const hs = st.sources_24h || 0;
      const cs = (c && c.sources_24h) || 0;
      decStat("trapped", formatNumber(st.active_count || 0),
        `${formatNumber(hs + cs)} sources caught · 24 h`, "blue",
        `${st.active_count || 0} tarpit connection(s) held open now. Sources in the last 24 h: ${hs} honeypot (counted since the last API restart) + ${cs} canary.`);
    } else {
      decStat("trapped", "—", dec.honeyErr ? "honeypot status unavailable" : "", dec.honeyErr ? "amber" : "blue");
    }
    // 2. bans 24 h
    const b = dec.summary && dec.summary.bans_24h;
    if (b && b.ok) {
      decStat("bans", formatNumber(b.total), `${formatNumber(b.honeypot)} honeypot · ${formatNumber(b.canary)} canary`,
        "red", `CrowdSec bans created in the last 24 h by the deception layer${b.stale ? " (last known numbers)" : ""}`);
    } else if (dec.summary) {
      decStat("bans", "—", "CrowdSec count unavailable", "amber");
    }
    // 3. reported 24 h
    const cm = dec.community;
    const r = cm && cm.reporting;
    if (r) {
      const q = (r.queue && r.queue.pending) || 0;
      if (!r.enabled) {
        decStat("reported", formatNumber(r.reported_24h || 0), q ? `reporting off · ${formatNumber(q)} held` : "reporting off", "amber",
          "Community reporting is switched off — catches stay on this router");
      } else {
        decStat("reported", formatNumber(r.reported_24h || 0),
          `last ${decAgo(r.last_report)}${q ? ` · ${formatNumber(q)} queued` : ""}`,
          r.status === "revoked" ? "red" : "teal",
          `Reports sent to tuxwall.org in the last 24 h; last report ${r.last_report ? formatDateTime(r.last_report) : "never"}`);
      }
    }
    // 4. honeypot
    const hstate = decHoneyState();
    if (hstate === "unknown") {
      decStat("honey", "Unknown", dec.honeyErr ? "status unavailable" : "loading…", "amber");
    } else {
      const n = (st.ports && st.ports.length) ? st.ports.length : (conf.ports || []).length;
      const fam = st.wan_ip6 ? "v4 + v6" : "v4";
      const ab = conf.auto_ban ? "auto-ban on" : "auto-ban off";
      if (hstate === "on") decStat("honey", "Listening", `${n} port${n === 1 ? "" : "s"} · ${fam} · ${ab}`, "green");
      else if (hstate === "waiting") {
        const w = honeyWaitText(st);
        decStat("honey", "Waiting", w.short, "amber", w.long);
      }
      else if (hstate === "down") decStat("honey", "Down", st.error ? "error — see the honeypot card" : "enabled but not listening", "red",
        st.error ? `Honeypot not listening: ${st.error}` : "");
      else decStat("honey", "Off", "no decoy ports open", "amber");
    }
    // 5. canary
    if (c && c.ok) {
      const l = decCanaryListening(c);
      const inst = c.install || {};
      if (c.installed === false) {
        decStat("canary", inst.running ? `Step ${inst.step || 0}/${inst.of || 6}` : "Off",
          inst.running ? "installing OpenCanary" : "not installed · see the canary card", "amber",
          inst.running ? `Installing OpenCanary: step ${inst.step || 0} of ${inst.of || 6}` : "OpenCanary is not installed on this router");
      }
      else if (!c.active) decStat("canary", "Stopped", "no emulators listening", "amber", c.hint || "");
      else if (l.of && l.n < l.of) decStat("canary", "Partial", `${l.n} of ${l.of} services listening`, "amber");
      else decStat("canary", "Running", `${l.n} of ${l.of} services listening`, "green");
    } else {
      decStat("canary", "Unknown", dec.canaryErr ? "status unavailable" : "loading…", "amber");
    }
    // 6. community
    const a = cm && cm.auto_ban;
    if (r) {
      const sub = `reporting ${r.enabled ? "on" : "off"} · auto-ban ${a && a.enabled ? "on" : "off"}`;
      if (!r.enabled) decStat("community", "Local only", sub, "amber");
      else if (r.status === "approved") decStat("community", "Approved", sub, "green");
      else if (r.status === "pending") decStat("community", "Pending", sub, "amber", "This install's key is waiting for approval by the tuxwall.org admin");
      else if (r.status === "revoked") decStat("community", "Revoked", sub, "red");
      else decStat("community", r.status_checking ? "Checking" : "Unknown", sub, "blue");
    }
    // announce state changes (not every poll) for screen readers
    const sig = [hstate, c ? (c.active ? "canary on" : "canary off") : "", r ? (r.enabled ? r.status : "local") : ""].join("|");
    const live = document.getElementById("dec-live");
    if (live && dec.announced && sig !== dec.announced) {
      live.textContent = `Deception status: honeypot ${hstate === "on" ? "listening" : hstate}, ` +
        `canary ${c && c.active ? "running" : "stopped"}, community ${r ? (r.enabled ? r.status : "reporting off") : "unknown"}.`;
    }
    if (h || c) dec.announced = sig;
  }

  function decLogKind(msg) {
    // failures first (a ban or a listener that did not work), then guard /
    // watchdog notices, then plain bans
    if (/error|failed|refused|could not|exhaust|errno|cscli exit|not banned locally|died|dead\b/i.test(msg)) return "bad";
    if (/watchdog|guard|not banned\/reported|never banned|not reported|skipped|local-only|local only|dropped|over capacity|restart|spoofable/i.test(msg)) return "warn";
    if (/banned/i.test(msg)) return "ban";
    return "";
  }

  function renderDecActivity() {
    const st = (dec.honey && dec.honey.state) || {};
    const topEl = document.getElementById("dec-top");
    if (topEl) {
      const top = (st.top || []).slice(0, 8);
      const max = Math.max(1, ...top.map((t) => t.hits || 0));
      topEl.innerHTML = top.length
        ? top.map((t) => `<li><span class="mono dec-top-ip">${esc(t.ip)}</span><span class="dec-top-bar" aria-hidden="true"><i style="width:${Math.max(4, Math.round(((t.hits || 0) / max) * 100))}%"></i></span><b class="dec-top-n">${formatNumber(t.hits)}<span class="bk-sr"> connections</span></b></li>`).join("")
        : `<li class="dec-empty">${dec.honey ? "No tarpit sources in the last 24 h." : "Loading…"}</li>`;
    }
    const logEl = document.getElementById("dec-log");
    if (logEl) {
      const lines = (st.log || []).slice(-20).reverse();
      logEl.innerHTML = lines.length
        ? lines.map((line) => {
          const m = /^\[(\d\d:\d\d:\d\d)\]\s*(.*)$/.exec(String(line));
          const t = m ? m[1] : "";
          const msg = m ? m[2] : String(line);
          const kind = decLogKind(msg);
          return `<li${kind ? ` data-kind="${kind}"` : ""}><span class="mono dec-log-t">${esc(t)}</span><span class="dec-log-m">${esc(msg)}</span></li>`;
        }).join("")
        : `<li class="dec-empty">${dec.honey ? "No events since the last API start." : "Loading…"}</li>`;
    }
    const g = document.getElementById("dec-guard");
    const lg = st.lan_guard;
    if (g) {
      if (!lg) { g.hidden = true; return; }
      const nets = (lg.nets || []).map((n) => `<span class="dec-net mono">${esc(n)}</span>`).join("");
      g.innerHTML = `<div class="dec-guard-copy"><strong>LAN guard</strong>` +
        `<span class="muted">Treated as yours — closed at once, never trapped, banned or reported${nets ? ":" : "."}</span></div>` +
        (nets ? `<div class="dec-nets">${nets}</div>` : "") +
        `<div class="dec-guard-counts">${decMetaHtml([
          ["LAN connections closed", formatNumber(lg.closed || 0)],
          ["never-ban skips", formatNumber(lg.guarded || 0)],
          ["over-cap drops", formatNumber(lg.dropped || 0)],
        ])}<span class="muted dec-guard-since">since the last API restart</span></div>`;
      g.hidden = false;
    }
  }

  function renderHoneypot(d) {
    if (!d || !d.ok) {
      dec.honeyErr = (d && d.error) || "unavailable";
      if (els.secHoneyHint) els.secHoneyHint.textContent = "Status unavailable — retrying";
      renderDecStats();
      return;
    }
    dec.honey = d;
    dec.honeyErr = "";
    const conf = d.conf || {};
    const st = d.state || {};
    const stats = st.stats || {};
    const lim = st.limits || { total: 256, per_ip: 8, hold: 14400 };
    const formBusy = decFormDirty || (document.activeElement && document.activeElement.closest
      && document.activeElement.closest("#dec-honey-card .dec-form"));
    if (!formBusy) {
      els.secHoneyPorts.value = (conf.ports || []).join(", ");
      els.secHoneyAutoban.checked = !!conf.auto_ban;
      els.secHoneyThreshold.value = conf.ban_threshold || 1;
    }
    const hstate = decHoneyState();
    if (hstate === "on") {
      els.secHoneyHint.textContent = `Listening on ${st.wan_ip}${st.wan_ip6 ? " and " + st.wan_ip6 : ""}`;
    } else if (hstate === "waiting") {
      els.secHoneyHint.textContent = honeyWaitText(st).long;
    } else if (hstate === "down") {
      els.secHoneyHint.textContent = st.error ? `Not listening — ${st.error}` : "Enabled but not listening (waiting for the WAN address)";
    } else {
      els.secHoneyHint.textContent = "Off — no decoy ports open";
    }
    const on = !!conf.enabled;
    setBtnIcon(els.secHoneyToggle, on ? "disable" : "enable", on ? "Disable" : "Enable", on);
    els.secHoneyToggle.className = "btn btn-sm btn-act " + (on ? "btn-danger" : "btn-primary");
    els.secHoneyToggle.setAttribute("aria-label", on ? "Disable the honeypot" : "Enable the honeypot");
    const dot = document.getElementById("honey-status-dot");
    if (dot) dot.dataset.status = hstate === "on" ? "active" : hstate === "waiting" ? "unknown" : "inactive";   // waiting: neutral, not a fault

    const ports = (st.ports && st.ports.length) ? st.ports : (conf.ports || []);
    if (els.secHoneyChips) {
      const html = decPortChips(ports, hstate === "on", hstate === "on" ? "Listening" : "Configured");
      els.secHoneyChips.innerHTML = html;
      els.secHoneyChips.hidden = !html;
    }
    if (els.secHoneyMeta) {
      const total = stats.total || 0;
      const items = [
        hstate === "on" && st.started_at ? ["Listening since", formatDateTime(st.started_at)] : null,
        ["Caught since restart", `${formatNumber(total)} connections · ${formatNumber(stats.unique || 0)} sources`],
        ["Time wasted", `${((stats.wasted || 0) / 3600).toFixed(1)} h`],
        ["Auto-ban", conf.auto_ban
          ? `on · after ${conf.ban_threshold || 1} hit${(conf.ban_threshold || 1) === 1 ? "" : "s"} · 1 year`
          : "off (catches are still reported)"],
        ["Banned / reported", `${formatNumber(stats.banned || 0)} / ${formatNumber(stats.reported || 0)}`],
        ["Caps", `${lim.per_ip} per source · ${lim.total} total · ${Math.round((lim.hold || 14400) / 3600)} h hold`],
        stats.ban_failed ? ["Ban failures", formatNumber(stats.ban_failed), "bad"] : null,
        (stats.accept_errors || stats.thread_errors)
          ? ["Listener errors", formatNumber((stats.accept_errors || 0) + (stats.thread_errors || 0)), "bad"] : null,
      ];
      els.secHoneyMeta.innerHTML = decMetaHtml(items);
      els.secHoneyMeta.hidden = false;
    }

    const now = Date.now() / 1000;
    const rows = [];
    (st.active || []).slice(0, 25).forEach((a) => {
      rows.push(`<tr><td><span class="badge sev-HIGH">trapping</span></td><td class="mono">${esc(a.ip)}</td><td class="mono">${esc(a.port)}</td><td class="mono">${formatDuration(now - a.connected_at)}</td><td class="muted">${formatTime(a.connected_at)}</td></tr>`);
    });
    (st.traps || []).slice(0, 15).forEach((t) => {
      rows.push(`<tr><td><span class="badge sev-LOW">released</span></td><td class="mono">${esc(t.ip)}</td><td class="mono">${esc(t.port)}</td><td class="mono">${formatDuration(t.duration)}</td><td class="muted">${formatTime(t.connected_at)}</td></tr>`);
    });
    els.secHoneyBody.innerHTML = rows.join("")
      || `<tr><td colspan="5" class="empty">${hstate === "on" ? "Listening — no scanners trapped since the last restart." : "The honeypot is not listening."}</td></tr>`;
    renderHoneyPrompt();
    renderDecStats();
    renderDecActivity();
  }

  function renderCanary(c) {
    if (!c || !c.ok) {
      dec.canaryErr = (c && c.error) || "unavailable";
      if (els.secCanaryHint) els.secCanaryHint.textContent = "Status unavailable — retrying";
      if (els.secCanaryChips) els.secCanaryChips.hidden = true;
      if (els.secCanaryMeta) els.secCanaryMeta.hidden = true;
      renderDecStats();
      return;
    }
    dec.canary = c;
    dec.canaryErr = "";
    const notInstalled = c.installed === false;
    ["sec-canary-table-wrap", "sec-canary-log-hint"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.hidden = notInstalled;
    });
    els.secCanaryToggle.hidden = notInstalled;
    if (notInstalled) {
      if (els.secCanaryChips) els.secCanaryChips.hidden = true;
      if (els.secCanaryMeta) els.secCanaryMeta.hidden = true;
      const libs = document.getElementById("sec-canary-libs");
      if (libs) libs.hidden = true;
      const inst = c.install || {};
      els.secCanaryHint.textContent = inst.running
        ? `Installing · step ${inst.step || 0} of ${inst.of || 6}`
        : "Not installed — OpenCanary is not on this router yet";
      const dot = document.getElementById("canary-status-dot");
      if (dot) dot.dataset.status = inst.running ? "unknown" : "inactive";
      renderCanaryInstall(c);
      renderDecStats();
      return;
    }
    renderCanaryInstall(c);
    const mods = c.modules || [];
    const l = decCanaryListening(c);
    els.secCanaryHint.textContent = c.active
      ? `Running · ${l.n} of ${l.of} services listening on the WAN IPv4`
      : (c.hint ? c.hint.replace(/ - /g, " — ") : "Stopped — no emulators listening");
    const dot = document.getElementById("canary-status-dot");
    if (dot) dot.dataset.status = c.active ? "active" : "inactive";
    setBtnIcon(els.secCanaryToggle, c.active ? "disable" : "enable", c.active ? "Disable" : "Enable", !!c.active);
    els.secCanaryToggle.className = "btn btn-sm btn-act " + (c.active ? "btn-danger" : "btn-primary");
    els.secCanaryToggle.setAttribute("aria-label", c.active ? "Disable the canary" : "Enable the canary");
    if (els.secCanaryChips) {
      const html = mods.length
        ? `<span class="dec-chips-label">${c.active ? "Services" : "Configured"}</span>` +
          mods.map((m) => {
            const on = c.active && l.set.has(parseInt(m.port, 10));
            return `<span class="dec-chip${on ? "" : " is-off"}" title="${on ? "listening" : "not listening"}"><b>${esc(String(m.port))}</b>` +
              `<span class="dec-chip-svc">${esc(m.name)}</span></span>`;
          }).join("")
        : "";
      els.secCanaryChips.innerHTML = html;
      els.secCanaryChips.hidden = !html;
    }
    if (els.secCanaryMeta) {
      els.secCanaryMeta.innerHTML = decMetaHtml([
        ["Events 24 h", formatNumber(c.events_24h || 0)],
        ["Sources 24 h", formatNumber(c.sources_24h || 0)],
        ["Credentials captured 24 h", formatNumber(c.creds_24h || 0)],
        // counted in the background (3.4.1): "…" until the first count arrives
        ["Active canary bans", c.bans_active == null ? "…" : formatNumber(c.bans_active)],
        c.last_ban_ip ? ["Last banned", c.last_ban_ip] : null,
        ["Ban term", "1 year (TCP interactions)"],
      ]);
      els.secCanaryMeta.hidden = false;
    }
    const evs = c.events || [];
    els.secCanaryBody.innerHTML = evs.map((e) => {
      const cred = e.service === "ssh login attempt" ? " sev-MEDIUM" : "";
      return `<tr><td class="muted">${formatTime(e.ts)}</td><td class="mono">${esc(e.src)}</td><td>${esc(e.service)}</td><td class="mono">${esc(e.dst_port)}</td><td class="mono${cred}">${esc(e.detail)}</td></tr>`;
    }).join("")
      || `<tr><td colspan="5" class="empty">No canary events yet.</td></tr>`;
    renderCanaryLibs(c.libs);
    renderDecStats();
  }

  // Honeypot libraries (3.4.1): weekly OSV check of the OpenCanary venv and
  // the admin update (backup, test copy, apply, verify, automatic rollback).
  let canaryLibsTimer = null;
  function renderCanaryLibs(l) {
    const box = document.getElementById("sec-canary-libs");
    if (!box) return;
    if (!l || !l.installed) { box.hidden = true; return; }
    box.hidden = false;
    const isAdmin = state.role === "admin";
    const job = l.job || {};
    const vul = l.vulnerable || [];
    const sevCls = (s) => ({ CRITICAL: "sev-HIGH", HIGH: "sev-HIGH", MODERATE: "sev-MEDIUM", MEDIUM: "sev-MEDIUM", LOW: "sev-LOW" }[s] || "badge-static");
    const nAdv = vul.reduce((n, p) => n + (p.advisories || []).length, 0);
    let status;
    if (job.running) status = [job.kind === "update" ? "Updating" : "Checking", "…"];
    else if (!l.checked_at) status = ["Not checked yet", l.last_error ? "check failed" : "…", l.last_error ? "bad" : ""];
    else if (!vul.length) status = ["No known vulnerabilities", `${formatNumber(l.packages || 0)} libraries`];
    else status = [`${nAdv} advisor${nAdv === 1 ? "y" : "ies"} in ${vul.length} librar${vul.length === 1 ? "y" : "ies"}`, `max ${((vul[0].advisories || [])[0] || {}).severity || "UNKNOWN"}`, "bad"];
    const items = [["Honeypot libraries", status[0] + (status[1] ? ` · ${status[1]}` : ""), status[2]]];
    if (l.checked_at) items.push(["Checked", formatTime(l.checked_at)]);
    if (l.last_error) items.push(["Last check failed", l.last_error.error || "error", "bad"]);
    const up = l.update;
    if (job.running && job.kind === "update") items.push(["Update", "testing a copy, then applying — takes a minute or two"]);
    else if (job.finished && job.ok === false && job.message) items.push([job.kind === "update" ? "Update" : "Check", job.message, "bad"]);
    else if (up && up.at) items.push(["Last update", `${formatTime(up.at)} · ${up.message || (up.ok ? "done" : "failed")}`, up.ok ? "" : "bad"]);
    document.getElementById("sec-canary-libs-meta").innerHTML = decMetaHtml(items);
    const wrap = document.getElementById("sec-canary-libs-wrap");
    wrap.hidden = !vul.length;
    document.getElementById("sec-canary-libs-body").innerHTML = vul.map((p) => {
      const adv = p.advisories || [];
      const top = adv.length ? adv[0].severity : "UNKNOWN";
      const used = [...new Set(adv.filter((a) => a.relevance === "enabled").flatMap((a) => a.touches || []))];
      const unused = adv.length && adv.every((a) => a.relevance === "unused");
      const affects = used.length ? used.join(", ") : unused ? "not used by the enabled emulators" : "not determinable";
      const label = { held: "held (14-day wait)", "no-fix": "no fix yet", pinned: "pinned" }[p.status] || p.status;
      const upd = p.status === "update" ? `<b class="mono">${esc(p.target)}</b>` : `<span class="muted" title="${esc(p.note || "")}">${esc(label)}</span>`;
      const ids = adv.slice(0, 3).map((a) => `<span class="badge ${sevCls(a.severity)}" title="${esc(a.summary || "")}${a.fixed ? ` (fixed in ${esc(a.fixed)})` : ""}">${esc(a.id)}</span>`).join(" ") +
        (adv.length > 3 ? ` <span class="muted">+${adv.length - 3}</span>` : "");
      return `<tr><td><b>${esc(p.name)}</b></td><td class="mono">${esc(p.version)}</td><td>${upd}</td>` +
        `<td><span class="badge ${sevCls(top)}">${esc(top)}</span> ${ids}</td><td class="muted">${esc(affects)}</td></tr>`;
    }).join("");
    const chk = document.getElementById("sec-canary-libs-check");
    const upd = document.getElementById("sec-canary-libs-update");
    chk.hidden = !isAdmin;
    chk.disabled = !!job.running;
    upd.hidden = !isAdmin || !(l.updatable || []).length;
    upd.disabled = !!job.running;
    upd.dataset.specs = (l.updatable || []).join(" ");
    if (canaryLibsTimer) { clearTimeout(canaryLibsTimer); canaryLibsTimer = null; }
    if (job.running) canaryLibsTimer = setTimeout(refreshCanary, 4000);
  }

  // Honeypot prompt (Deception only): while the honeypot is off, a card at the
  // top says what it is and offers the honeypot card's own Enable.
  function renderHoneyPrompt() {
    const card = document.getElementById("dec-honey-prompt");
    if (!card) return;
    const d = dec.honey;
    const conf = (d && d.conf) || {};
    if (!d || conf.enabled) { card.hidden = true; return; }
    const admin = isAdminUser();
    const ports = (conf.ports || []).map((p) => parseInt(p, 10)).filter((p) => p > 0);
    const thr = conf.ban_threshold || 1;
    const r = dec.community && dec.community.reporting;
    const rep = r ? (r.enabled ? "it is on now" : "it is off right now") : "";
    const chips = decPortChips(ports, false, "Decoy ports");
    document.getElementById("dec-honey-prompt-body").innerHTML =
      `<p class="dec-prompt-lead">A tarpit on unused WAN ports. Nothing legitimate connects to them, so whatever does is a scanner: ` +
      `the honeypot holds the connection open to waste its time.</p>` +
      (chips ? `<div class="dec-chips">${chips}</div>` : "") +
      `<ul class="dec-prompt-list">` +
      `<li>Listens on the WAN addresses only (IPv4 + IPv6) and opens WAN allow rules only for the ports it binds. Your LAN, VLANs and WireGuard are never trapped.</li>` +
      `<li>${conf.auto_ban ? `Catches are banned locally in CrowdSec for 1 year (after ${thr} hit${thr === 1 ? "" : "s"}).` : "Auto-ban is off: catches are not banned locally until you switch it on."}</li>` +
      `<li>Catches are reported to the tuxwall.org community ban list while community reporting is on${rep ? ` — ${esc(rep)}` : ""}.</li>` +
      `</ul>` +
      (admin ? "" : `<p class="dec-prompt-note muted">An administrator can turn it on.</p>`);
    document.getElementById("dec-honey-prompt-on").hidden = !admin;
    card.hidden = false;
  }

  // Install canaries (Deception only, admin): OpenCanary ships with the package
  // but inactive. GET /api/security/canary/install -> what it does,
  // preconditions, the job; POST starts the job (one at a time).
  const canaryInstall = { data: null, fetchedAt: 0, timer: null, busy: false, done: null };
  function canaryInstallSteps(steps, job) {
    const cur = job.running ? job.step || 0 : 0;
    const failed = job.ok === false ? job.failed_step || 0 : 0;
    return `<ol class="dec-steps">${(steps || []).map((s) => {
      let st = "todo";
      if (job.ok === true) st = "done";
      else if (failed && s.n === failed) st = "failed";
      else if (failed && s.n < failed) st = "done";
      else if (cur && s.n < cur) st = "done";
      else if (cur && s.n === cur) st = "active";
      const word = { done: "done", failed: "failed", active: "running", todo: "" }[st];
      const phase = st === "active" && job.phase
        ? ` <span class="muted">· ${esc(job.phase === "preflight" ? "checking the WAN address and decoy ports" : job.phase)}</span>` : "";
      return `<li data-st="${st}"><span class="dec-step-n" aria-hidden="true">${s.n}</span>` +
        `<span class="dec-step-l">${esc(s.label)}${phase}</span>${word ? `<span class="bk-sr"> (${word})</span>` : ""}</li>`;
    }).join("")}</ol>`;
  }
  // decoys the install will set up: the template's, minus any the pre-check leaves out
  // (the SSH decoy when this router's own SSH server holds its port)
  function canaryInstallPorts(d) {
    const pc = (d.preflight || []).find((p) => p.id === "ports") || {};
    const skip = new Set((pc.skipped || []).map((m) => m.name));
    return (d.ports || []).filter((m) => !skip.has(m.name)).map((m) => `${String(m.name).toUpperCase()} ${m.port}`).join(", ");
  }
  function canaryInstallWhat(d) {
    const v = d.versions || {};
    const ports = esc(canaryInstallPorts(d));
    return `<ul class="dec-prompt-list">` +
      `<li>Downloads OpenCanary${v.opencanary ? " " + esc(v.opencanary) : ""} and scapy${v.scapy ? " " + esc(v.scapy) : ""} from PyPI into <code>/opt/opencanary</code>.</li>` +
      `<li>Creates the <code>opencanary</code> system user and the <code>opencanary</code> service (sandboxed, never root).</li>` +
      `<li>Opens the decoy ports${ports ? ` <b>${ports}</b>` : ""} on the WAN IPv4 address only, and only the ones the canary really binds. IPv6 and the LAN stay closed.</li>` +
      `<li>Bans every source that touches them for 1 year and reports it to tuxwall.org while community reporting is on.</li>` +
      `</ul>`;
  }
  function renderCanaryInstall(c) {
    const box = document.getElementById("sec-canary-install");
    if (!box) return;
    const body = document.getElementById("sec-canary-install-body");
    const actions = document.getElementById("sec-canary-install-actions");
    const d = canaryInstall.data;
    const job = (d && d.job) || (c && c.install) || {};
    if (c && c.installed !== false) {
      box.hidden = !canaryInstall.done;
      actions.hidden = true;
      if (canaryInstall.done) {
        body.innerHTML = `<p class="dec-install-result" data-kind="ok"><b>Canaries installed.</b> The emulators run on the WAN IPv4; their firewall rules follow the ports they bind.</p>`;
      }
      canaryInstallTimerStop();
      return;
    }
    box.hidden = false;
    const admin = isAdminUser();
    const lead = `<p class="dec-prompt-lead">OpenCanary is not installed. Its decoy services answer on the WAN IPv4 address, ` +
      `and any internet source that touches one is a scanner or an attacker.</p>`;
    if (!admin) {
      actions.hidden = true;
      body.innerHTML = lead + (job.running
        ? `<p class="dec-install-result" data-kind="run">An administrator is installing it: step ${job.step || 0} of ${job.of || 6}${job.label ? ` (${esc(job.label)})` : ""}.</p>`
        : `<p class="dec-prompt-note muted">An administrator can install it here. It downloads OpenCanary from PyPI and opens the decoy ports on the WAN IPv4 address.</p>`);
      return;
    }
    const age = Date.now() - canaryInstall.fetchedAt;
    const stale = !d || age > 60000 || (age > 3000 && c && c.install && c.install.running && !(d.job || {}).running);
    if (stale && !canaryInstall.busy) refreshCanaryInstall();
    if (!d) {
      body.innerHTML = lead + `<p class="dec-prompt-note muted">Loading what the install would do…</p>`;
      actions.hidden = true;
      return;
    }
    let html = lead;
    if (!d.shipped) {
      html += `<p class="dec-install-result" data-kind="warn">The canary files are not on this router. Update TuxWall to a release that ships them, then come back here.</p>`;
      body.innerHTML = html;
      actions.hidden = true;
      return;
    }
    if (job.running) {
      html += `<p class="dec-install-result" data-kind="run"><b>Installing</b> — step ${job.step || 0} of ${job.of || 6}. ` +
        `This takes a few minutes; you can leave this page, it keeps running.</p>` + canaryInstallSteps(d.steps, job);
      if (job.message) html += `<p class="dec-prompt-note muted">${esc(job.message)}</p>`;
    } else {
      if (job.ok === false && job.finished) {
        html += `<div class="dec-install-result" data-kind="bad"><b>The last install failed</b> (${esc(formatDateTime(job.finished))}). ${esc(job.message || "")}` +
          `<span class="dec-install-undo">It undid itself: no WAN port was left open and the service is not enabled.</span></div>` +
          canaryInstallSteps(d.steps, job);
      }
      html += `<h3 class="dec-panel-h">What Install canaries does</h3>` + canaryInstallWhat(d);
      const pre = d.preflight || [];
      if (pre.length) {
        html += `<h3 class="dec-panel-h">Before it starts</h3><ul class="dec-checks">` + pre.map((p) =>
          `<li data-ok="${p.ok ? "1" : "0"}"><span class="dec-check-i" aria-hidden="true">${p.ok ? "✓" : "!"}</span>` +
          `<span><b>${esc(p.label)}</b><span class="bk-sr">${p.ok ? " (met)" : " (not met)"}</span> <span class="muted">${esc(p.message)}</span></span></li>`).join("") + `</ul>`;
      }
    }
    if ((job.tail || []).length) {
      html += `<details class="dec-install-out"${job.ok === false ? " open" : ""}><summary>Install output (last ${job.tail.length} lines)</summary>` +
        `<pre class="mono">${esc(job.tail.join("\n"))}</pre></details>`;
    }
    body.innerHTML = html;
    const pre = d.preflight || [];
    const blocked = pre.some((p) => !p.ok);
    actions.hidden = !!job.running;
    const go = document.getElementById("sec-canary-install-go");
    go.disabled = blocked || canaryInstall.busy;
    document.getElementById("sec-canary-install-note").textContent = blocked
      ? "Fix the points marked above, then check again."
      : "Asks for confirmation first.";
    canaryInstallTimerStop();
    if (job.running) canaryInstall.timer = setTimeout(refreshCanaryInstall, 2500);
  }
  function canaryInstallTimerStop() {
    if (canaryInstall.timer) { clearTimeout(canaryInstall.timer); canaryInstall.timer = null; }
    return false;
  }
  async function refreshCanaryInstall() {
    if (!isAdminUser()) return;
    canaryInstall.busy = true;
    try {
      const d = await fetchJSON("/api/security/canary/install");
      const prev = canaryInstall.data && canaryInstall.data.job;
      canaryInstall.data = d;
      canaryInstall.fetchedAt = Date.now();
      const job = d.job || {};
      // the stat card and the card head follow the fast install poll, not only the canary poll
      if (dec.canary && dec.canary.installed === false) {
        dec.canary.install = Object.assign({}, dec.canary.install || {}, job);
        if (els.secCanaryHint) {
          els.secCanaryHint.textContent = job.running
            ? `Installing · step ${job.step || 0} of ${job.of || 6}` : "Not installed — OpenCanary is not on this router yet";
        }
        renderDecStats();
      }
      if (prev && prev.running && !job.running) {
        if (job.ok) {
          canaryInstall.done = job;
          decSay("Canaries installed.");
        } else {
          decSay("Canary install failed: " + (job.message || ""));
        }
        canaryInstall.busy = false;
        await refreshCanary();
        return;
      }
    } catch (err) {
      canaryInstall.fetchedAt = Date.now();     // no retry storm: the next try comes with a later poll
      showBanner(true, "Install canaries: " + err.message);
    }
    canaryInstall.busy = false;
    renderCanaryInstall(dec.canary);
  }

  async function refreshHoneypot() {
    try {
      renderHoneypot(await fetchJSON("/api/security/honeypot"));
    } catch (err) {
      renderHoneypot({ ok: false, error: err.message });
    }
  }

  async function refreshCanary() {
    try {
      renderCanary(await fetchJSON("/api/security/canary"));
    } catch (err) {
      // A failed/slow status read must not leave the card silently stuck on
      // its static "Enable"/off markup - that reads as "canary disabled".
      renderCanary({ ok: false, error: err.message });
    }
  }

  async function refreshDecSummary() {
    try {
      dec.summary = await fetchJSON("/api/security/deception");
    } catch (err) {
      dec.summary = { ok: false, bans_24h: { ok: false } };
    }
    renderDecStats();
  }

  document.addEventListener("tw:community-settings", (e) => {
    dec.community = e.detail || null;
    renderHoneyPrompt();
    renderDecStats();
  });

  function decSay(msg) {
    const live = document.getElementById("dec-live");
    if (live) live.textContent = msg;
  }

  // --- Security ▸ Tripwire (phase 3 layout): status cards, status + settings,
  // checks, event history. Counts come from the event history; imported
  // events that today's always-on rules exclude (now_excluded) never count.
  const TRIP_MODES = ["disabled", "logonly", "medium", "high"];
  const TRIP_MODE_LABEL = { disabled: "Off", logonly: "Log only", medium: "Medium", high: "High" };
  const TRIP_CLASS_DESC = {
    "successful-admin": "An attacker appears to have GAINED administrator access to a system",
    "attempted-admin": "An attacker attempted to gain administrator privileges",
    "trojan-activity": "Trojan or malware network activity was detected",
    "web-application-attack": "An attack against a web application (injection / code execution attempt)",
    "shellcode-detect": "Executable exploit code was detected in network traffic",
    "canary-egress": "The honeypot process attempted an outbound connection — presumed deception-layer compromise",
  };
  const TRIP_STRENGTH_DESC = {
    medium: "Checks set to Block cut internet access: traffic to and from the WAN is dropped (IPv4 + IPv6). VPN→LAN, LAN↔VLAN and other internal traffic keep working, and the router stays reachable (WireGuard too).",
    high: "Checks set to Block cut all forwarding (internet, VPN→LAN, between VLANs) and close new connections from the internet to the router — reachable from the LAN only. WAN DHCP keeps working.",
  };
  const TRIP_EGRESS_NOTE = "While tripped the router itself may only reach DNS (its resolver), time (NTP), WAN DHCP and your push server; everything else it sends to the internet is refused until you resolve.";
  const TRIP_STRENGTH_SHORT = { medium: "Cuts internet access", high: "All forwarding + internet → router" };
  const TRIP_ACTION_LABEL = { off: "Off", log: "Log only", block: "Block" };
  const TRIP_RESULT_LABEL = {
    block: "Blocked", log: "Logged", counted: "Below threshold", excluded: "Excluded",
    absorb: "Absorbed", off: "Off",
  };
  // Plain-English copy per check (falls back to the engine's description).
  const TRIP_CHECK_INFO = {
    "suricata.successful-admin": {
      what: "Suricata reports that an attacker appears to have gained administrator access to a system (priority-1, successful-admin).",
      fp: "rare — admin-looking strings in plain-HTTP traffic to your own devices.",
    },
    "suricata.attempted-admin": {
      what: "Exploit attempts and botnet scanners trying to gain administrator privileges (priority-1, attempted-admin).",
      fp: "internet scanners (Mirai-style) that fail anyway; LAN apps posting code-like data, e.g. Home Assistant.",
    },
    "suricata.trojan-activity": {
      what: "Traffic matching known malware or trojan command-and-control (priority-1, trojan-activity).",
      fp: "outdated threat-intel rules that hit a shared CDN or hosting address.",
    },
    "suricata.web-application-attack": {
      what: "Injection or code-execution attempts against a web application — SQL injection, command injection, PHP code in a POST.",
      fp: "dashboards and APIs on the LAN whose normal requests look like code (Home Assistant, admin panels).",
    },
    "suricata.shellcode-detect": {
      what: "Executable exploit code (shellcode) inside network traffic (priority-1, shellcode-detect).",
      fp: "binary downloads, updates or compressed streams that happen to resemble shellcode.",
    },
    "canary.egress": {
      what: "The honeypot (OpenCanary) opened a connection out of the router. It never should, so the deception layer is presumed compromised.",
      fp: "late replies to scanners on a canary port; loopback traffic is already ignored.",
    },
  };
  const TRIP_COUNTED = new Set(["log", "block", "counted"]);
  const TRIP_TONES = ["green", "amber", "red", "blue", "purple", "teal", "orange"];
  const TRIP_CHEV = '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>';
  const TRIP_BLOCK_ICO = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/></svg>';
  let tripLast = null;
  let tripSummary = null;
  let tripSumAt = 0;
  let tripSumBusy = false;
  let tripOlder = { at: 0, row: null };
  let tripStateKey = "";
  let tripChecksSig = "";
  const tripHist = { offset: 0, limit: 25, total: 0, items: [], open: new Set() };

  function tripRowCounted(r) { return TRIP_COUNTED.has(r.action) && !r.excluded && !r.now_excluded; }
  function tripRowExcluded(r) { return r.action === "excluded" || !!r.excluded || !!r.now_excluded; }

  function tripReasonText(d) {
    const raw = typeof d.reason === "string" ? d.reason.trim() : "";
    if (raw) return raw;
    return TRIP_CLASS_DESC[d.class] || d.class || "Intrusion-class event detected";
  }

  function tripKv(label, value, wide) {
    return `<div class="trip-kv${wide ? " trip-kv-wide" : ""}"><dt>${esc(label)}</dt><dd>${esc(value)}</dd></div>`;
  }

  function tripSrc(v) {
    if (!v) return "—";
    const s = String(v);
    return s.startsWith("local:") ? "local (" + s.replace(/^local:/, "") + ")" : s;
  }

  function tripWhen(ts) {
    return ts ? formatDateTime(ts) + " (" + formatRelative(ts) + ")" : "—";
  }

  function tripDst(r) {
    if (r.dst) return String(r.dst);
    if (r.dst_ip) return r.dst_ip + (r.dst_port ? ":" + r.dst_port : "");
    return "";
  }

  function tripCheck(id) {
    return ((tripLast || {}).checks || []).find((x) => x.id === id) || null;
  }

  function tripShortLabel(label) {
    return String(label || "").replace(/^(Suricata|Canary):\s*/i, "");
  }

  function tripHistLabel(id) {
    const c = tripCheck(id);
    if (c) return c.label;
    if (id === "manual") return "Manual / test trip";
    const later = ((tripLast || {}).coming_later || []).find((x) => x.id === id);
    return later ? later.label : (id || "?");
  }

  function tripCheckShort(id) {
    const c = tripCheck(id);
    if (!c) return id === "manual" ? "Manual / test" : (id || "?");
    return c.source === "canary" ? "Canary egress" : "Suricata " + tripShortLabel(c.label).replace(/^(successful|attempted) administrator privilege gain$/i, "$1-admin");
  }

  function tripStateOf(d) {
    if (d.tripped) return "tripped";
    const list = d.checks || [];
    if (!d.config_available || !list.length) {
      return d.mode === "medium" || d.mode === "high" ? "armed" : (d.mode === "logonly" ? "logonly" : "off");
    }
    if (!d.enabled) return "off";
    if (list.some((c) => c.action === "block")) return "armed";
    if (list.some((c) => c.action === "log")) return "logonly";
    return "off";
  }

  function tripBlockingChecks(d) {
    return (d.checks || []).filter((c) => c.action === "block");
  }

  function tripStrengthText() {
    const d = tripLast || {};
    return (d.strength === "high" ? "HIGH" : "MEDIUM") + ": " + TRIP_STRENGTH_DESC[d.strength === "high" ? "high" : "medium"] + " " + TRIP_EGRESS_NOTE;
  }

  function tripEgressText(d) {
    const eg = d.egress || {};
    const rules = d.rules || {};
    const push = (eg.hosts || []).map((h) => h.host + (h.port && h.port !== 443 ? ":" + h.port : ""));
    if (rules.egress === false) return "Restriction not present (re-applied by the watchdog)";
    const base = "DNS, NTP, WAN DHCP" + (push.length ? " + push (" + push.join(", ") + ")" : " (no push server configured)");
    if (d.phase === "recovery") return base + " + the recovery allowlist · DNS limited to it";
    return base + " · everything else refused · DNS answers all names";
  }

  // ---- Status cards -------------------------------------------------------
  function tripStat(key, value, sub, tone, title) {
    const v = document.getElementById("sec-trip-st-" + key);
    const s = document.getElementById("sec-trip-st-" + key + "-sub");
    const card = document.getElementById("sec-trip-st-" + key + "-card");
    if (v) v.textContent = value;
    if (s) s.textContent = sub || "";
    if (card) {
      if (tone) {
        TRIP_TONES.forEach((t) => card.classList.toggle("stat-c-" + t, t === tone));
        card.dataset.tone = tone;
      }
      card.title = title || (sub ? value + " — " + sub : "");
    }
  }

  function renderTripStats(d) {
    const state = tripStateOf(d);
    const list = d.checks || [];
    const nb = list.filter((c) => c.action === "block").length;
    const nl = list.filter((c) => c.action === "log").length;
    const strength = d.strength === "high" ? "high" : "medium";
    const tripMode = d.trip_mode === "medium" ? "MEDIUM" : "HIGH";

    const rx = d.phase === "recovery" ? ((d.recovery || {}).recovery || null) : null;
    if (state === "tripped" && rx) {
      tripStat("state", "Recovery", `${tripMode} · ${formatDuration(rx.remaining || 0)} left`, "amber",
        "Recovery mode: the network is still contained; the router may also reach the AI allowlist until the timer runs out.");
    } else if (state === "tripped") {
      const age = Math.max(1, Date.now() / 1000 - (d.since || Date.now() / 1000));
      tripStat("state", "Tripped", `${tripMode} · contained ${formatDuration(age)}`, "red");
    } else if (state === "armed") {
      tripStat("state", "Armed", `Blocks on ${nb} check${nb === 1 ? "" : "s"}`, "green");
    } else if (state === "logonly") {
      tripStat("state", "Log only", "Records, never blocks", "blue");
    } else {
      tripStat("state", "Off", d.enabled === false ? "Master switch is off" : "Every check is Off", "amber");
    }

    tripStat("strength", strength === "high" ? "High" : "Medium",
      TRIP_STRENGTH_SHORT[strength] + (nb ? "" : " · unused"),
      strength === "high" ? "orange" : "purple",
      TRIP_STRENGTH_DESC[strength] + (nb ? "" : " No check is set to Block, so nothing is cut today."));

    if (d.config_available && list.length) {
      const on = list.filter((c) => c.action !== "off").length;
      tripStat("checks", `${on} of ${list.length}`,
        d.enabled ? `${nb} on Block · ${nl} log only` : "Master switch is off",
        d.enabled ? "teal" : "amber");
    } else {
      tripStat("checks", "—", "Engine did not answer", "amber");
    }

    const sum = tripSummary;
    if (sum) {
      const extra = [];
      extra.push(`${formatNumber(sum.excluded)} excluded`);
      if (sum.absorbed) extra.push(`${formatNumber(sum.absorbed)} absorbed`);
      tripStat("events", `${formatNumber(sum.day)} / ${formatNumber(sum.week)}`, extra.join(" · ") + " (7 d)",
        sum.blockedDay ? "red" : (sum.day ? "amber" : "blue"),
        `${sum.day} counted in 24 h, ${sum.week} in 7 days. Ignored in 7 days: ${sum.excluded} excluded (exclusions or always-ignored traffic), ${sum.absorbed} absorbed by the deception layer.`);
      const last = sum.last || tripOlder.row;
      if (last) {
        tripStat("last", formatRelative(last.ts), `${tripCheckShort(last.check)} · ${TRIP_RESULT_LABEL[last.action] || last.action}`,
          last.action === "block" ? "red" : "purple",
          `${formatDateTime(last.ts)} — ${tripHistLabel(last.check)} (${TRIP_RESULT_LABEL[last.action] || last.action})`);
      } else {
        tripStat("last", "None", "Nothing counted in 90 days", "green");
      }
    } else {
      tripStat("events", "—", "Reading history …", "blue");
      tripStat("last", "—", "Reading history …", "purple");
    }

    const e = d.engine || {};
    const w = e.watchers || {};
    const wanted = e.wanted || {};
    const live = ["suricata", "canary"].filter((n) => wanted[n] !== false && w[n]);
    const beat = e.heartbeat_age != null ? `heartbeat ${Math.round(e.heartbeat_age)} s` : "";
    if (!e.active) {
      tripStat("engine", "Unknown", "Status unavailable", "amber");
    } else if (e.healthy) {
      if (d.mode === "disabled") tripStat("engine", "Idle", ["Detection off", beat].filter(Boolean).join(" · "), "teal");
      else tripStat("engine", "Healthy", [`${live.length} watcher${live.length === 1 ? "" : "s"}`, beat].filter(Boolean).join(" · "), "green");
    } else if (e.needed) {
      tripStat("engine", "Not watching", (e.problems || [])[0] || "A watcher is down", "red", (e.problems || []).join("; "));
    } else {
      tripStat("engine", "Idle", (e.problems || [])[0] || "Nothing to watch", "amber", (e.problems || []).join("; "));
    }

    const ann = state + "|" + (e.healthy === false && e.needed ? "bad" : "ok");
    const live2 = document.getElementById("sec-trip-live");
    if (live2 && tripStateKey && ann !== tripStateKey) {
      const words = { tripped: "Tripwire tripped — network contained", armed: "Tripwire armed", logonly: "Tripwire in log-only mode", off: "Tripwire off" };
      live2.textContent = words[state] + (ann.endsWith("bad") ? ". Engine not watching." : ".");
    }
    tripStateKey = ann;
  }

  // ---- Status card ---------------------------------------------------------
  function renderTripMessage(d) {
    if (!els.secTripMessage) return;
    const msg = els.secTripMessage;
    const state = tripStateOf(d);
    const mode = TRIP_MODES.includes(d.mode) ? d.mode : "disabled";
    const tripMode = TRIP_MODES.includes(d.trip_mode) ? d.trip_mode : "high";
    const lastTrip = !d.tripped && (d.trips || 0) > 0 && (d.reason || d.class) && d.since;
    const lastTripKv = lastTrip
      ? tripKv("Last trip", `${formatDateTime(d.since)} · ${String(tripMode).toUpperCase()} · resolved${d.resolved_at ? " " + formatRelative(d.resolved_at) : ""}${d.resolved_by ? " by " + d.resolved_by : ""}`, true)
      : "";
    els.secTripMsgSev.hidden = true;
    msg.querySelector(".trip-message-ico").innerHTML = d.tripped || state !== "off"
      ? '<svg viewBox="0 0 24 24"><path d="M12 9v4"/><path d="M12 17h.01"/><path d="M10.3 3.9 2.4 18a2 2 0 0 0 1.7 3h15.8a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0Z"/></svg>'
      : '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M12 7v5"/><path d="M12 16h.01"/></svg>';

    if (d.tripped) {
      const age = Math.max(1, Date.now() / 1000 - (d.since || Date.now() / 1000));
      msg.dataset.kind = "tripped";
      els.secTripMsgTitle.textContent = "Tripped — network contained";
      els.secTripMsgMeta.textContent =
        `For ${formatDuration(age)} · ${String(tripMode).toUpperCase()} strength · ${d.check ? tripHistLabel(d.check) : "trip event"}`;
      els.secTripMsgSev.hidden = false;
      els.secTripMsgSev.textContent = String(tripMode).toUpperCase();
      let reason = tripReasonText(d);
      if (state === "tripped" && (mode === "disabled" || mode === "logonly")) {
        reason += ` — no check is on Block any more (${TRIP_MODE_LABEL[mode]}), but that does not lift this trip: the ${String(tripMode).toUpperCase()} lockdown stays until you resolve it below.`;
      }
      els.secTripMsgReason.textContent = reason;
      els.secTripMsgGrid.innerHTML = [
        d.check ? tripKv("Check", tripHistLabel(d.check)) : "",
        tripKv("Class", d.class || "—"),
        tripKv("Source", tripSrc(d.src_ip)),
        tripKv("Destination", d.dst || "—"),
        tripKv("Containment", d.rules_present ? (tripMode === "high" ? "All forwarding + internet → router dropped" : "Internet access dropped (WAN in + out) · internal traffic flows") : "Rules not present (re-applied by the watchdog)"),
        tripKv("Router egress", tripEgressText(d), true),
        tripKv("Tripped at", d.since ? formatDateTime(d.since) : "—"),
        tripKv("Recovery mode", d.phase === "recovery" && (d.recovery || {}).recovery
          ? "Active until " + formatTime(Date.now() / 1000 + ((d.recovery.recovery || {}).remaining || 0))
          : "Not active — see Recovery mode below"),
        tripKv("Signature", d.signature || "—", true),
      ].join("");
      return;
    }

    const sum = tripSummary;
    if (state === "off" && !(sum && sum.last)) {
      msg.dataset.kind = "idle";
      els.secTripMsgTitle.textContent = "Tripwire is off";
      els.secTripMsgMeta.textContent = d.enabled === false ? "The master switch is off — no check runs." : "Every check is Off — nothing is watched.";
      els.secTripMsgReason.textContent = "Set a check to Log only to record its events, or to Block to contain the network when one is detected.";
      els.secTripMsgGrid.innerHTML = lastTripKv;
      return;
    }

    if (sum && sum.last) {
      const r = sum.last;
      const blocked = r.action === "block";
      msg.dataset.kind = blocked ? "last" : "armed";
      els.secTripMsgTitle.textContent = "Last counted event — " + tripHistLabel(r.check);
      els.secTripMsgMeta.textContent = `${tripWhen(r.ts)} · ${TRIP_RESULT_LABEL[r.action] || r.action}` +
        (r.action === "log" ? " — recorded, nothing was blocked" : (r.action === "counted" ? " — below the threshold, nothing was blocked" : ""));
      const desc = TRIP_CLASS_DESC[r.class] || r.class || "Trip-class event";
      els.secTripMsgReason.textContent = desc.replace(/[.\s]+$/, "") + "." +
        (sum.excluded ? ` ${formatNumber(sum.excluded)} other event${sum.excluded === 1 ? " was" : "s were"} excluded in the last 7 days.` : "");
      const sig = r.sig && !/^\[TUXWALL-/.test(r.sig) ? r.sig : "";
      els.secTripMsgGrid.innerHTML = [
        tripKv("Source", tripSrc(r.src) + (r.src_port ? ":" + r.src_port : "")),
        tripKv("Destination", tripDst(r) || "—"),
        r.iface ? tripKv("Interface", r.iface) : "",
        sig ? tripKv("Signature", sig + (r.sid ? ` (SID ${r.sid})` : ""), true) : "",
        r.decision ? tripKv("Decision", r.decision, true) : "",
        lastTripKv,
      ].join("");
      return;
    }

    msg.dataset.kind = "armed";
    if (!sum) {
      els.secTripMsgTitle.textContent = state === "armed" ? "Armed" : (state === "logonly" ? "Log only" : "Tripwire");
      els.secTripMsgMeta.textContent = "Reading the event history …";
      els.secTripMsgReason.textContent = "";
      els.secTripMsgGrid.innerHTML = lastTripKv;
      return;
    }
    els.secTripMsgTitle.textContent = state === "off" ? "Tripwire is off" : "No counted events";
    const ign = [];
    if (sum.excluded) ign.push(`${formatNumber(sum.excluded)} excluded`);
    if (sum.absorbed) ign.push(`${formatNumber(sum.absorbed)} absorbed by the deception layer`);
    els.secTripMsgMeta.textContent = "Nothing has counted in the last 7 days" + (ign.length ? ` (${ign.join(", ")} — ignored by design)` : "") + ".";
    els.secTripMsgReason.textContent = state === "armed"
      ? "Matching events of the checks set to Block contain the network and need your admin password to restore."
      : (state === "logonly"
          ? "Matching events of the active checks are recorded and pushed — no check is on Block, so nothing is cut."
          : "Set a check to Log only or Block to start watching.");
    els.secTripMsgGrid.innerHTML = lastTripKv;
  }

  const TRIP_WATCHER_LABEL = { suricata: "Suricata watcher", canary: "Canary watcher" };

  function renderTripHealth(d) {
    if (!els.secTripHealth) return;
    const e = d.engine || {};
    const w = e.watchers || {};
    let ok = "ok";
    let text;
    if (!e.active) {
      ok = "unknown"; text = "Engine status unavailable";
    } else if (e.healthy) {
      if (d.mode === "disabled") {
        ok = "idle";
        text = "Engine running · detection off" + (d.tripped ? " · re-enforcing the trip" : "");
      } else {
        const wanted = e.wanted || {};
        const live = ["suricata", "canary"].filter((n) => wanted[n] !== false);
        text = "Engine running · " + (live.length ? "" : "no check needs a watcher") + live.map((n) => {
          const x = w[n] || {};
          return (TRIP_WATCHER_LABEL[n] || n) + " ok" + (x.age != null ? " (" + Math.round(x.age) + " s)" : "");
        }).join(" · ");
      }
    } else {
      ok = e.needed ? "bad" : "idle";
      text = (e.needed ? "Not watching: " : "Engine: ") + (e.problems || []).join("; ");
    }
    els.secTripHealth.dataset.ok = ok;
    els.secTripHealthText.textContent = text;
  }

  function showTripNotice(text) {
    if (!els.secTripNotice) return;
    els.secTripNotice.textContent = text || "";
    els.secTripNotice.hidden = !text;
  }

  function tripPaneVisible() {
    return !!(els.secTripChecks && els.secTripChecks.offsetParent !== null);
  }

  async function refreshTripwire() {
    let d;
    try { d = await fetchJSON("/api/security/tripwire"); }
    catch (_) { return; }
    if (!d || !d.ok) return;
    tripLast = d;

    const state = tripStateOf(d);
    const tripMode = TRIP_MODES.includes(d.trip_mode) ? d.trip_mode : "high";
    const eng = d.engine || {};
    const unhealthy = eng.needed && eng.healthy === false;
    const nb = tripBlockingChecks(d).length;

    if (els.secTripCard) els.secTripCard.dataset.state = state === "off" ? "disabled" : state;
    if (els.secTripBadge) {
      els.secTripBadge.dataset.state = state;
      els.secTripBadge.textContent = d.tripped
        ? String(tripMode).toUpperCase() + (d.phase === "recovery" ? " · RECOVERY" : " · CONTAINED")
        : ({ armed: "ARMED · " + (d.strength === "high" ? "HIGH" : "MEDIUM"), logonly: "LOG ONLY", off: "OFF" })[state];
    }
    if (els.secTripHint) {
      els.secTripHint.textContent = d.tripped
        ? "Network contained since " + formatDateTime(d.since) + " — resolve below"
        : ({
            armed: `Blocking on ${nb} check${nb === 1 ? "" : "s"} at ${d.strength === "high" ? "High" : "Medium"} strength`,
            logonly: "Recording and pushing — nothing is ever cut",
            off: d.enabled === false ? "Master switch is off" : "Every check is Off",
          })[state];
    }
    if (els.secTripDot) {
      els.secTripDot.dataset.status = d.tripped ? "crit"
        : (unhealthy ? "inactive" : (state === "off" ? "unknown" : "ok"));
    }
    renderTripControls(d);
    renderTripChecks(d);
    renderTripStats(d);
    renderTripHealth(d);
    renderTripMessage(d);
    renderTripRecovery(d);
    if (!d.tripped) showTripNotice("");
    if (els.secTripResolve) els.secTripResolve.hidden = !d.tripped;
    tripResolveReady();
    if (els.tripBanner) {
      const rx = d.phase === "recovery" ? ((d.recovery || {}).recovery || null) : null;
      if (rx) {
        els.tripBanner.hidden = false;
        els.tripBanner.dataset.phase = "recovery";
        els.tripBanner.textContent = "TRIPWIRE RECOVERY MODE: the network is still contained (" +
          String(d.trip_mode || "?").toUpperCase() + "); the router may also reach " +
          ((rx.hosts || []).length ? (rx.hosts || []).length + " allowlisted service" + ((rx.hosts || []).length === 1 ? "" : "s") : "no internet service") +
          " until " + formatTime(Date.now() / 1000 + (rx.remaining || 0)) +
          ", then the full block returns. Security > Tripwire.";
      } else if (d.tripped) {
        els.tripBanner.hidden = false;
        els.tripBanner.dataset.phase = "tripped";
        els.tripBanner.textContent = "TRIPWIRE TRIPPED (" +
          String(d.trip_mode || "?").toUpperCase() + "): network contained - " +
          (d.reason || "intrusion-class event") +
          ". This will NOT auto-restore. Resolve under Security > Tripwire.";
      } else els.tripBanner.hidden = true;
    }
    if (tripPaneVisible()) {
      refreshTripSummary(false);
      refreshTripHistory();
    }
  }

  // Counted / excluded / absorbed events of the last 7 days (newest first,
  // paged); a counted event older than that is looked up once in a while.
  async function refreshTripSummary(force) {
    if (tripSumBusy || (!force && Date.now() - tripSumAt < 25000)) return;
    tripSumBusy = true;
    try {
      const now = Date.now() / 1000;
      const since = Math.floor(now - 7 * 86400);
      const rows = [];
      let offset = 0, total = 0, pages = 0;
      do {
        const r = await fetchJSON(`/api/security/tripwire/history?since=${since}&offset=${offset}&limit=200`);
        if (!r || !r.ok) throw new Error("history unavailable");
        rows.push(...(r.items || []));
        total = r.total || 0;
        offset += 200;
        pages += 1;
      } while (offset < total && pages < 25);
      const sum = { day: 0, week: 0, blockedDay: 0, excluded: 0, absorbed: 0, perCheck: {}, last: null };
      rows.forEach((r) => {
        const pc = sum.perCheck[r.check] || (sum.perCheck[r.check] = { day: 0, week: 0, excluded: 0, absorbed: 0 });
        const recent = now - (r.ts || 0) < 86400;
        if (tripRowCounted(r)) {
          sum.week += 1; pc.week += 1;
          if (recent) { sum.day += 1; pc.day += 1; if (r.action === "block") sum.blockedDay += 1; }
          if (!sum.last || r.ts > sum.last.ts) sum.last = r;
        } else if (r.action === "absorb") {
          sum.absorbed += 1; pc.absorbed += 1;
        } else if (tripRowExcluded(r)) {
          sum.excluded += 1; pc.excluded += 1;
        }
      });
      if (!sum.last && Date.now() - tripOlder.at > 300000) {
        let best = null;
        for (const action of ["block", "log"]) {
          const r = await fetchJSON(`/api/security/tripwire/history?action=${action}&limit=100`);
          const hit = ((r && r.items) || []).find(tripRowCounted);
          if (hit && (!best || hit.ts > best.ts)) best = hit;
        }
        tripOlder = { at: Date.now(), row: best };
      }
      if (sum.last) tripOlder = { at: 0, row: null };
      tripSummary = sum;
      tripSumAt = Date.now();
    } catch (_) {
      // keep the previous summary; the next refresh retries
    } finally {
      tripSumBusy = false;
    }
    if (tripLast && tripSummary) {
      renderTripStats(tripLast);
      renderTripMessage(tripLast);
      renderTripCheckCounts(tripLast);
    }
  }

  // ---- Settings card -------------------------------------------------------
  function renderTripControls(d) {
    const strength = d.strength === "high" ? "high" : "medium";
    if (els.secTripMaster && document.activeElement !== els.secTripMaster) {
      els.secTripMaster.checked = !!d.enabled;
      els.secTripMaster.disabled = !d.config_available;
    }
    if (els.secTripMasterNote) {
      const on = (d.checks || []).filter((c) => c.action !== "off").length;
      els.secTripMasterNote.textContent = d.enabled
        ? (on ? `On — ${on} of ${(d.checks || []).length} checks active. Off stops every check; settings are kept.` : "On — but every check is Off, so nothing is watched.")
        : "Off — no check runs; the per-check settings are kept.";
    }
    if (els.secTripStrength) {
      els.secTripStrength.querySelectorAll("[data-trip-strength]").forEach((btn) => {
        const on = btn.dataset.tripStrength === strength;
        btn.classList.toggle("active", on);
        btn.setAttribute("aria-pressed", on ? "true" : "false");
        btn.disabled = !!d.tripped || !d.config_available;
        btn.title = d.tripped ? "Resolve the trip before changing the block strength" : "";
      });
    }
    if (els.secTripStrengthNote) {
      const nb = tripBlockingChecks(d).length;
      els.secTripStrengthNote.textContent = (d.tripped ? "Locked while tripped. " : "") +
        TRIP_STRENGTH_DESC[strength] + " Both limit the router's own internet traffic to DNS, time and push." +
        (nb ? "" : " No check is on Block, so nothing is cut today.");
    }
    const n = d.notify || {};
    const busy = els.secTripNotifySave && els.secTripNotifySave.dataset.busy;
    if (!busy && els.secTripNotifySave && els.secTripNotifySave.disabled) {
      // only resync while the user has no unsaved change
      if (els.secTripNotifyLog) els.secTripNotifyLog.checked = n.on_log !== false;
      if (els.secTripNotifyWin && document.activeElement !== els.secTripNotifyWin) els.secTripNotifyWin.value = n.window_minutes || 10;
    }
    [els.secTripNotifyLog, els.secTripNotifyWin].forEach((x) => { if (x) x.disabled = !d.config_available; });
  }

  function tripNotifyDirty() {
    const n = (tripLast || {}).notify || {};
    if (!els.secTripNotifySave) return;
    const dirty = !!els.secTripNotifyLog && (els.secTripNotifyLog.checked !== (n.on_log !== false) ||
      String(els.secTripNotifyWin.value) !== String(n.window_minutes || 10));
    els.secTripNotifySave.disabled = !dirty;
    els.secTripNotifySave.classList.toggle("btn-primary", dirty);
  }
  [els.secTripNotifyLog, els.secTripNotifyWin].forEach((x) => {
    if (x) { x.addEventListener("input", tripNotifyDirty); x.addEventListener("change", tripNotifyDirty); }
  });

  // POST that understands the engine's "confirmation required" (409): asks,
  // then retries once with confirm:true.
  async function tripPost(url, body, confirmText) {
    const send = async (b) => {
      const res = await fetch(url, {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify(b), cache: "no-store",
      });
      if (res.status === 401) handleSessionExpired();
      let data = {};
      try { data = await res.json(); } catch (_) { data = {}; }
      return { status: res.status, data };
    };
    let r = await send(body);
    if (r.status === 409 && r.data.confirm_required && !body.confirm) {
      if (!(await window.twConfirm(confirmText || r.data.error))) return null;
      r = await send(Object.assign({}, body, { confirm: true }));
    }
    if (!r.data.ok) throw new Error(r.data.error || ("HTTP " + r.status));
    return r.data;
  }

  // ---- Checks ---------------------------------------------------------------
  function tripDomId(id) { return "trip-ck-" + String(id).replace(/[^a-z0-9]+/gi, "-"); }

  function tripCheckHtml(c) {
    const info = TRIP_CHECK_INFO[c.id] || {};
    const suri = c.source === "suricata";
    const dom = tripDomId(c.id);
    const btns = ["off", "log", "block"].map((a) =>
      `<button type="button" class="seg-btn" data-trip-act="${a}" aria-pressed="false">${a === "block" ? TRIP_BLOCK_ICO : ""}<span>${TRIP_ACTION_LABEL[a]}</span></button>`).join("");
    return `<div class="trip-check" data-check="${esc(c.id)}" data-action="${esc(c.action)}" role="group" aria-labelledby="${dom}-t">
      <div class="trip-check-main">
        <div class="trip-check-copy">
          <div class="trip-check-title"><span class="trip-src" data-src="${esc(c.source)}">${suri ? "Suricata" : "Canary"}</span><strong id="${dom}-t">${esc(tripShortLabel(c.label))}</strong></div>
          <p class="trip-check-what">${esc(info.what || c.description || "")}</p>
          ${info.fp ? `<p class="trip-check-fp"><span>Typical false positives:</span> ${esc(info.fp)}</p>` : ""}
        </div>
        <div class="trip-check-side">
          <div class="trip-counts" data-role="counts">
            <span class="trip-count"><b data-n="day">0</b><small>24 h</small></span>
            <span class="trip-count"><b data-n="week">0</b><small>7 d</small></span>
          </div>
          <div class="seg-btns trip-acts" role="group" aria-label="${esc(tripShortLabel(c.label))}: action">${btns}</div>
        </div>
      </div>
      <div class="trip-check-bar">
        <span class="trip-chip" data-role="thr"></span>
        <span class="trip-chip" data-role="excl"></span>
        ${suri
          ? `<label class="trip-wan" title="Only events whose source is on the internet (WAN) count"><span class="fw-switch trip-switch-sm"><input type="checkbox" data-role="wan"><span class="fw-switch-slider"></span></span><span>Internet only</span></label>`
          : `<span class="trip-chip trip-chip-quiet">Loopback ignored</span>`}
        <span class="trip-check-btns">
          <button type="button" class="btn btn-sm trip-edit-btn" data-do="edit" aria-expanded="false" aria-controls="${dom}-ed">${TRIP_CHEV}<span>Threshold &amp; exclusions</span></button>
          <button type="button" class="btn btn-sm" data-do="test" aria-describedby="${dom}-tr">Test</button>
        </span>
      </div>
      <div class="trip-test-result" id="${dom}-tr" data-role="test" role="status" aria-live="polite" hidden></div>
      <div class="trip-check-editor" id="${dom}-ed" hidden>
        <div class="trip-ed-grid">
          <label class="fw-field"><span>Trigger after (events)</span><input type="number" min="1" max="100" inputmode="numeric" data-f="count"></label>
          <label class="fw-field"><span>Within (minutes)</span><input type="number" min="1" max="1440" inputmode="numeric" data-f="minutes"></label>
          <label class="fw-field trip-wide"><span>Excluded IPs / CIDRs (${suri ? "source or destination" : "destination"}), one per line</span><textarea rows="2" data-f="ips" spellcheck="false" placeholder="e.g. ${esc(lanHintText("{lan3}.181"))} or 203.0.113.0/24" data-lan-placeholder="e.g. {lan3}.181 or 203.0.113.0/24"></textarea></label>
          ${suri ? `<label class="fw-field trip-wide"><span>Excluded Suricata signature IDs</span><textarea rows="1" data-f="sids" spellcheck="false" placeholder="e.g. 2031123"></textarea></label>` : ""}
          <label class="fw-field trip-wide"><span>Test with ${suri ? "source" : "destination"} address (optional)</span><input type="text" data-f="test-src" spellcheck="false" autocomplete="off" placeholder="${suri ? "e.g. 203.0.113.9 — a simulated attacker" : "e.g. 203.0.113.9"}"></label>
        </div>
        <p class="muted trip-always">Always ignored: ${suri ? "traffic sent by the router itself, and loopback traffic" : "loopback traffic (OUT=lo) that never left the router"}.</p>
        <div class="trip-ed-actions">
          <button type="button" class="btn btn-sm btn-primary" data-do="save">Save</button>
          <button type="button" class="btn btn-sm" data-do="cancel">Cancel</button>
        </div>
      </div>
    </div>`;
  }

  function tripFillEditor(row, c) {
    const ex = c.exclusions || {};
    const th = c.threshold || {};
    const set = (f, v) => { const el = row.querySelector(`[data-f="${f}"]`); if (el) el.value = v; };
    set("count", th.count || 1);
    set("minutes", th.minutes || 5);
    set("ips", (ex.ips || []).join("\n"));
    set("sids", (ex.sids || []).join(" "));
  }

  function tripSyncCheck(row, c, force) {
    row.dataset.action = c.action;
    row.querySelectorAll("[data-trip-act]").forEach((b) => {
      const on = b.dataset.tripAct === c.action;
      b.classList.toggle("active", on);
      b.setAttribute("aria-pressed", on ? "true" : "false");
    });
    const ex = c.exclusions || {};
    const th = c.threshold || {};
    const thr = row.querySelector('[data-role="thr"]');
    if (thr) {
      const n = th.count || 1;
      thr.textContent = n === 1 ? "Fires on the first event" : `${n} events within ${th.minutes || 5} min`;
    }
    const excl = row.querySelector('[data-role="excl"]');
    if (excl) {
      const k = (ex.ips || []).length + (ex.sids || []).length;
      excl.textContent = k ? `${k} exclusion${k === 1 ? "" : "s"}` : "No exclusions";
      excl.classList.toggle("trip-chip-quiet", !k);
      excl.title = [(ex.ips || []).join(", "), (ex.sids || []).map((s) => "SID " + s).join(", ")].filter(Boolean).join(" · ");
    }
    const wan = row.querySelector('[data-role="wan"]');
    if (wan && !wan.dataset.busy) wan.checked = ex.wan_only !== false;
    const ed = row.querySelector(".trip-check-editor");
    if (!force && ed && !ed.hidden) return;      // never clobber an edit in progress
    tripFillEditor(row, c);
  }

  function renderTripCheckCounts(d) {
    if (!els.secTripChecks) return;
    const per = tripSummary ? tripSummary.perCheck : null;
    els.secTripChecks.querySelectorAll(".trip-check[data-check]").forEach((row) => {
      const c = (d.checks || []).find((x) => x.id === row.dataset.check);
      if (!c) return;
      const k = per ? (per[c.id] || { day: 0, week: 0, excluded: 0, absorbed: 0 }) : { day: (c.counts || {}).day || 0, week: (c.counts || {}).week || 0, excluded: (c.counts || {}).excluded_week || 0 };
      const box = row.querySelector('[data-role="counts"]');
      if (!box) return;
      box.querySelector('[data-n="day"]').textContent = formatNumber(k.day);
      box.querySelector('[data-n="week"]').textContent = formatNumber(k.week);
      box.dataset.hot = k.day ? "1" : "0";
      const extra = [];
      if (k.excluded) extra.push(`${k.excluded} excluded`);
      if (k.absorbed) extra.push(`${k.absorbed} absorbed`);
      const t = `Counted events: ${k.day} in 24 h, ${k.week} in 7 days` + (extra.length ? ` (ignored in 7 days: ${extra.join(", ")})` : "");
      box.title = t;
      box.setAttribute("aria-label", t);
    });
  }

  function renderTripChecks(d) {
    if (!els.secTripChecks) return;
    const list = d.checks || [];
    if (!d.config_available || !list.length) {
      els.secTripChecks.innerHTML = `<p class="muted trip-empty">The tripwire engine did not answer — check settings are unavailable.</p>`;
      tripChecksSig = "";
      return;
    }
    const sig = list.map((c) => c.id).join("|");
    if (sig !== tripChecksSig) {
      els.secTripChecks.innerHTML = list.map(tripCheckHtml).join("");
      tripChecksSig = sig;
      fillTripHistChecks(list);
    }
    const byId = new Map(list.map((c) => [c.id, c]));
    els.secTripChecks.querySelectorAll(".trip-check[data-check]").forEach((row) => {
      const c = byId.get(row.dataset.check);
      if (c) tripSyncCheck(row, c, false);
    });
    renderTripCheckCounts(d);
    if (els.secTripChecksNote) {
      const n = { off: 0, log: 0, block: 0 };
      list.forEach((c) => { n[c.action] = (n[c.action] || 0) + 1; });
      els.secTripChecksNote.textContent = `${n.block} Block · ${n.log} Log only · ${n.off} Off` +
        (d.enabled ? " — counts are counted events (24 h · 7 d)" : " — master switch is off");
    }
    if (els.secTripLater) {
      const later = d.coming_later || [];
      els.secTripLater.innerHTML = later.length
        ? `<p class="trip-later-head">Coming later</p>` + later.map((c) =>
            `<div class="trip-check trip-check-later"><div class="trip-check-main"><div class="trip-check-copy"><div class="trip-check-title"><strong>${esc(c.label)}</strong></div><p class="trip-check-what">${esc(c.why || "")}</p></div><span class="trip-later-badge">Coming later</span></div></div>`).join("")
        : "";
    }
  }

  function tripCheckFromRow(row) {
    const v = (f) => { const el = row.querySelector(`[data-f="${f}"]`); return el ? el.value : ""; };
    const patch = {
      threshold: { count: Number(v("count")), minutes: Number(v("minutes")) },
      exclusions: { ips: v("ips").split(/[\s,]+/).filter(Boolean) },
    };
    if (row.querySelector('[data-f="sids"]')) {
      patch.exclusions.sids = v("sids").split(/[\s,]+/).filter(Boolean);
    }
    return patch;
  }

  async function tripSetAction(row, action) {
    const id = row.dataset.check;
    const c = tripCheck(id) || {};
    if (c.action === action) return;
    let confirm = false;
    if (action === "block") {
      let text = `Set “${c.label || id}” to BLOCK?\n\nA matching event will cut the network at the current block strength — ${tripStrengthText()}\n\nIt never restores itself: an admin must resolve it with a password.`;
      if (!(tripLast || {}).enabled) text += "\n\nThe master switch is off, so this takes effect when it is turned on.";
      if (!(await window.twConfirm(text))) return;
      confirm = true;
    }
    const btns = Array.from(row.querySelectorAll("[data-trip-act]"));
    btns.forEach((b) => { b.disabled = true; });
    try {
      const res = await tripPost("/api/security/tripwire/checks", { checks: { [id]: { action } }, confirm });
      if (res && res.warning) showTripNotice(res.warning);
      await refreshTripwire();
    } catch (err) {
      showBanner(true, "Tripwire check: " + err.message);
    } finally {
      btns.forEach((b) => { b.disabled = false; });
    }
  }

  async function tripSetWan(row, input) {
    const id = row.dataset.check;
    const c = tripCheck(id) || {};
    const on = input.checked;
    if (!on && c.action === "block") {
      const ok = await window.twConfirm(
        `Let LAN and VPN traffic count for “${c.label || id}”?\n\nThis check is set to BLOCK: an event from inside your network will then cut the network too — ${tripStrengthText()}`);
      if (!ok) { input.checked = true; return; }
    }
    input.dataset.busy = "1";
    input.disabled = true;
    try {
      await tripPost("/api/security/tripwire/checks", { checks: { [id]: { exclusions: { wan_only: on } } } });
      if (window.twToast) window.twToast(`${tripShortLabel(c.label || id)}: ${on ? "internet-sourced events only" : "LAN and internet events count"}`, "success");
    } catch (err) {
      input.checked = !on;
      showBanner(true, "Tripwire check: " + err.message);
    } finally {
      delete input.dataset.busy;
      input.disabled = false;
      refreshTripwire();
    }
  }

  function tripToggleEditor(row, open) {
    const ed = row.querySelector(".trip-check-editor");
    const btn = row.querySelector('[data-do="edit"]');
    if (!ed || !btn) return;
    const show = open == null ? ed.hidden : open;
    if (show) {
      const c = tripCheck(row.dataset.check);
      if (c) tripFillEditor(row, c);
    }
    ed.hidden = !show;
    row.classList.toggle("is-editing", show);
    btn.setAttribute("aria-expanded", show ? "true" : "false");
    if (show) { const f = ed.querySelector("input, textarea"); if (f) f.focus(); }
  }

  async function tripSaveCheck(row) {
    const id = row.dataset.check;
    const btn = row.querySelector('[data-do="save"]');
    if (btn) btn.disabled = true;
    try {
      await tripPost("/api/security/tripwire/checks", { checks: { [id]: tripCheckFromRow(row) } });
      await refreshTripwire();
      const c = tripCheck(id);
      if (c) tripSyncCheck(row, c, true);
      tripToggleEditor(row, false);
      if (window.twToast) window.twToast("Saved: " + (c ? c.label : id), "success");
    } catch (err) {
      showBanner(true, "Tripwire check: " + err.message);
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function tripTestCheck(row) {
    const id = row.dataset.check;
    const out = row.querySelector('[data-role="test"]');
    const btn = row.querySelector('[data-do="test"]');
    const addr = (row.querySelector('[data-f="test-src"]') || {}).value || "";
    const suri = !!row.querySelector('[data-f="sids"]');
    const event = {};
    if (addr.trim()) event[suri ? "src" : "dst_ip"] = addr.trim();
    if (out) { out.hidden = false; out.dataset.kind = "busy"; out.textContent = "Testing …"; }
    if (btn) btn.disabled = true;
    try {
      const r = await tripPost("/api/security/tripwire/test", { check: id, event });
      const dcs = r.decision || {};
      const ev = r.event || {};
      out.dataset.kind = dcs.action;
      out.innerHTML = `<div class="trip-test-head"><span class="trip-result" data-action="${esc(dcs.action)}">${esc(TRIP_RESULT_LABEL[dcs.action] || dcs.action)}</span><span>${esc(dcs.reason || "")}</span>` +
        `<button type="button" class="trip-test-x" data-do="test-close" aria-label="Dismiss test result">&times;</button></div>` +
        `<span class="muted">Simulated ${esc(tripSrc(ev.src))} → ${esc(ev.dst || "?")} on ${esc(ev.iface || "?")}. A real event would: ${esc((dcs.would || []).join("; ") || "nothing")}. Nothing was recorded, pushed or blocked.</span>`;
    } catch (err) {
      out.dataset.kind = "error";
      out.textContent = "Test failed: " + err.message;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  if (els.secTripChecks) {
    els.secTripChecks.addEventListener("click", (ev) => {
      const row = ev.target.closest(".trip-check[data-check]");
      if (!row) return;
      const act = ev.target.closest("[data-trip-act]");
      if (act) { tripSetAction(row, act.dataset.tripAct); return; }
      const doBtn = ev.target.closest("[data-do]");
      if (!doBtn) return;
      const what = doBtn.dataset.do;
      if (what === "edit") tripToggleEditor(row);
      else if (what === "cancel") { tripToggleEditor(row, false); row.querySelector('[data-do="edit"]').focus(); }
      else if (what === "save") tripSaveCheck(row);
      else if (what === "test") tripTestCheck(row);
      else if (what === "test-close") { const o = row.querySelector('[data-role="test"]'); if (o) o.hidden = true; }
    });
    els.secTripChecks.addEventListener("change", (ev) => {
      const wan = ev.target.closest('[data-role="wan"]');
      if (wan) tripSetWan(wan.closest(".trip-check"), wan);
    });
    els.secTripChecks.addEventListener("keydown", (ev) => {
      if (ev.key !== "Escape") return;
      const row = ev.target.closest(".trip-check.is-editing");
      if (row) { tripToggleEditor(row, false); row.querySelector('[data-do="edit"]').focus(); }
    });
  }

  if (els.secTripMaster) els.secTripMaster.addEventListener("change", async () => {
    const on = els.secTripMaster.checked;
    const d = tripLast || {};
    const blocking = tripBlockingChecks(d);
    let text = on
      ? "Turn the tripwire ON?" + (blocking.length
          ? `\n\n${blocking.length} check(s) are set to BLOCK (${blocking.map((c) => c.label).join(", ")}): a matching event will cut the network — ${tripStrengthText()}`
          : "\n\nChecks set to Log only will record and push; none is set to Block.")
      : "Turn the tripwire OFF?\n\nNo check runs while it is off (the per-check settings are kept).";
    if (!on && d.tripped) text += "\n\nThe tripwire is TRIPPED right now. Turning it off does NOT lift the lockdown — resolve it with your admin password.";
    if (!(await window.twConfirm(text))) { els.secTripMaster.checked = !on; return; }
    els.secTripMaster.disabled = true;
    try {
      const res = await tripPost("/api/security/tripwire/config", { enabled: on, confirm: on && blocking.length > 0 });
      if (res && res.warning) showTripNotice(res.warning);
    } catch (err) {
      showBanner(true, "Tripwire: " + err.message);
    } finally {
      els.secTripMaster.disabled = false;
      refreshTripwire();
    }
  });

  if (els.secTripStrength) els.secTripStrength.addEventListener("click", async (ev) => {
    const btn = ev.target.closest("[data-trip-strength]");
    if (!btn || btn.classList.contains("active") || btn.disabled) return;
    const strength = btn.dataset.tripStrength;
    const d = tripLast || {};
    if (d.tripped) { showTripNotice("Resolve the trip before changing the block strength."); return; }
    const blocking = tripBlockingChecks(d);
    let text = `Change the block strength to ${strength.toUpperCase()}?\n\n${TRIP_STRENGTH_DESC[strength]}\n\n${TRIP_EGRESS_NOTE}`;
    text += blocking.length
      ? `\n\nApplies to the ${blocking.length} check(s) set to Block: ${blocking.map((c) => c.label).join(", ")}.`
      : "\n\nNo check is set to Block right now; this applies once one is.";
    if (!(await window.twConfirm(text))) return;
    try {
      await tripPost("/api/security/tripwire/config", { strength, confirm: true });
    } catch (err) {
      showBanner(true, "Tripwire block strength: " + err.message);
    }
    refreshTripwire();
  });

  if (els.secTripNotifySave) els.secTripNotifySave.addEventListener("click", async () => {
    const btn = els.secTripNotifySave;
    btn.dataset.busy = "1";
    try {
      await tripPost("/api/security/tripwire/config", { notify: {
        on_log: !!els.secTripNotifyLog.checked, window_minutes: Number(els.secTripNotifyWin.value) } });
      btn.disabled = true;
      btn.classList.remove("btn-primary");
      if (window.twToast) window.twToast("Notification policy saved", "success");
    } catch (err) {
      showBanner(true, "Tripwire notifications: " + err.message);
    } finally {
      delete btn.dataset.busy;
    }
    refreshTripwire();
  });

  // ---- Event history ----------------------------------------------------------
  function fillTripHistChecks(list) {
    const sel = els.secTripHistCheck;
    if (!sel) return;
    const cur = sel.value;
    const extra = [["manual", "Manual / test trip"]];
    sel.innerHTML = `<option value="">All checks</option>` +
      list.map((c) => `<option value="${esc(c.id)}">${esc(c.label)}</option>`).join("") +
      extra.map(([v, l]) => `<option value="${v}">${esc(l)}</option>`).join("");
    sel.value = cur;
  }

  function tripHistQuery() {
    const q = new URLSearchParams();
    if (els.secTripHistCheck && els.secTripHistCheck.value) q.set("check", els.secTripHistCheck.value);
    if (els.secTripHistAction && els.secTripHistAction.value) q.set("action", els.secTripHistAction.value);
    const span = Number((els.secTripHistRangeSel || {}).value || 0);
    if (span > 0) q.set("since", String(Math.floor(Date.now() / 1000 - span)));
    return q;
  }

  function tripHistKey(r, seen) {
    const base = [r.ts, r.check, r.action, r.src, r.dst, r.sid || ""].join("|");
    const n = (seen.get(base) || 0) + 1;
    seen.set(base, n);
    return base + "#" + n;
  }

  function tripHistDetails(r) {
    const kv = [];
    const add = (k, v) => { if (v !== undefined && v !== null && v !== "") kv.push(`<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`); };
    add("Check", tripHistLabel(r.check));
    add("Signature", r.sig);
    add("Signature ID", r.sid);
    add("Class", r.class);
    add("Source", tripSrc(r.src) + (r.src_port ? ":" + r.src_port : ""));
    add("Destination", tripDst(r));
    add("Protocol", r.proto);
    add("Interface", r.iface);
    add("Decision", r.decision);
    if (r.threshold && typeof r.threshold === "object") add("Threshold", `${r.threshold.count || 1} in ${r.threshold.minutes || 5} min`);
    if (r.strength) add("Block strength", String(r.strength).toUpperCase());
    if (r.now_excluded) add("Today", "excluded — " + r.now_excluded);
    if (r.imported) add("Origin", "imported from the pre-history tripwire.log");
    add("Recorded", formatDateTime(r.ts));
    return `<dl class="trip-dl">${kv.join("")}</dl>`;
  }

  function renderTripHistRows() {
    const seen = new Map();
    const rows = tripHist.items.map((r, i) => {
      const key = tripHistKey(r, seen);
      const open = tripHist.open.has(key);
      const tags = [];
      if (r.action === "block" && r.strength) tags.push(`<span class="trip-tag trip-tag-red">${esc(String(r.strength).toUpperCase())}</span>`);
      if (r.now_excluded) tags.push(`<span class="trip-tag" title="${esc("Today: " + r.now_excluded)}">excluded today</span>`);
      const where = `${tripSrc(r.src)}${r.src_port ? ":" + r.src_port : ""} → ${tripDst(r) || "?"}`;
      const did = "trip-hd-" + i;
      return `<tr class="trip-hist-row${open ? " is-open" : ""}" data-key="${esc(key)}" data-action="${esc(r.action)}"${r.now_excluded || r.excluded ? ' data-ignored="1"' : ""}>
        <td class="trip-hist-time"><span class="mono">${esc(formatDateTime(r.ts))}</span><span class="trip-age">${esc(formatRelative(r.ts))}</span></td>
        <td class="trip-hist-check">${esc(tripHistLabel(r.check))}</td>
        <td class="trip-hist-res"><span class="trip-result" data-action="${esc(r.action)}">${esc(TRIP_RESULT_LABEL[r.action] || r.action)}</span>${tags.join("")}</td>
        <td class="mono trip-hist-where">${esc(where)}${r.iface ? ` <span class="muted">(${esc(r.iface)})</span>` : ""}</td>
        <td class="trip-hist-reason">${esc(r.decision || "—")}</td>
        <td class="td-right trip-hist-tog"><button type="button" class="btn btn-sm btn-ghost trip-more-btn" aria-expanded="${open ? "true" : "false"}" aria-controls="${did}">${TRIP_CHEV}<span>Details</span></button></td>
      </tr>` + (open ? `<tr class="trip-hist-details" id="${did}"><td colspan="6">${tripHistDetails(r)}</td></tr>` : "");
    });
    const filtered = tripHistQuery().toString() !== "";
    els.secTripHistBody.innerHTML = rows.join("") ||
      `<tr><td colspan="6" class="empty trip-hist-empty"><strong>${filtered ? "No events match these filters" : "No events recorded yet"}</strong><span class="muted">${filtered ? "Widen the time range or clear the check / result filter." : "Events appear here as soon as an active check sees something — including excluded ones."}</span></td></tr>`;
  }

  let tripHistBusy = false;
  async function refreshTripHistory() {
    if (!els.secTripHistBody || tripHistBusy) return;
    tripHistBusy = true;
    const q = tripHistQuery();
    q.set("offset", tripHist.offset);
    q.set("limit", tripHist.limit);
    let d;
    try { d = await fetchJSON("/api/security/tripwire/history?" + q.toString()); }
    catch (_) { d = null; }
    tripHistBusy = false;
    if (!d || !d.ok) {
      if (!tripHist.items.length) els.secTripHistBody.innerHTML = `<tr><td colspan="6" class="empty">The event history could not be read.</td></tr>`;
      return;
    }
    tripHist.total = d.total || 0;
    if (tripHist.offset && tripHist.offset >= tripHist.total) {
      tripHist.offset = Math.max(0, Math.floor((tripHist.total - 1) / tripHist.limit) * tripHist.limit);
      refreshTripHistory();
      return;
    }
    tripHist.items = d.items || [];
    renderTripHistRows();
    const from = tripHist.total ? tripHist.offset + 1 : 0;
    const to = Math.min(tripHist.offset + tripHist.limit, tripHist.total);
    if (els.secTripHistRange) els.secTripHistRange.textContent = tripHist.total
      ? `${formatNumber(from)}–${formatNumber(to)} of ${formatNumber(tripHist.total)} events`
      : "0 events";
    if (els.secTripHistPrev) els.secTripHistPrev.disabled = tripHist.offset <= 0;
    if (els.secTripHistNext) els.secTripHistNext.disabled = to >= tripHist.total;
    [els.secTripHistCsv, els.secTripHistJson].forEach((b) => { if (b && !b.dataset.busy) b.disabled = !tripHist.total; });
    const hi = (tripLast || {}).history_info || {};
    if (els.secTripHistNote && hi.max_bytes) {
      els.secTripHistNote.textContent = `Every evaluated event, kept ${hi.days} days (max ${Math.round(hi.max_bytes / 1048576)} MB) — open a row for its details.`;
    }
  }

  [els.secTripHistCheck, els.secTripHistAction, els.secTripHistRangeSel].forEach((sel) => {
    if (sel) sel.addEventListener("change", () => { tripHist.offset = 0; tripHist.open.clear(); refreshTripHistory(); });
  });
  if (els.secTripHistPrev) els.secTripHistPrev.addEventListener("click", () => {
    tripHist.offset = Math.max(0, tripHist.offset - tripHist.limit); refreshTripHistory();
  });
  if (els.secTripHistNext) els.secTripHistNext.addEventListener("click", () => {
    if (tripHist.offset + tripHist.limit < tripHist.total) { tripHist.offset += tripHist.limit; refreshTripHistory(); }
  });
  if (els.secTripHistBody) els.secTripHistBody.addEventListener("click", (ev) => {
    const tr = ev.target.closest("tr.trip-hist-row");
    if (!tr) return;
    if (!ev.target.closest(".trip-more-btn") && (ev.target.closest("a, input, select, textarea") || String(window.getSelection() || ""))) return;
    const key = tr.dataset.key;
    if (tripHist.open.has(key)) tripHist.open.delete(key); else tripHist.open.add(key);
    renderTripHistRows();
    const again = Array.from(els.secTripHistBody.querySelectorAll("tr.trip-hist-row")).find((x) => x.dataset.key === key);
    if (again && ev.target.closest(".trip-more-btn")) again.querySelector(".trip-more-btn").focus();
  });

  const TRIP_EXPORT_COLS = ["time", "ts", "check", "check_label", "action", "result", "excluded", "now_excluded",
    "src", "src_port", "dst", "dst_ip", "dst_port", "proto", "iface", "class", "sig", "sid", "decision", "strength",
    "threshold", "imported"];

  async function tripExport(kind) {
    const btn = kind === "csv" ? els.secTripHistCsv : els.secTripHistJson;
    if (btn) { btn.dataset.busy = "1"; btn.disabled = true; }
    try {
      const q = tripHistQuery();
      const rows = [];
      let offset = 0, total = 0, pages = 0;
      do {
        q.set("offset", offset); q.set("limit", 200);
        const d = await fetchJSON("/api/security/tripwire/history?" + q.toString());
        if (!d || !d.ok) throw new Error("history unavailable");
        rows.push(...(d.items || []));
        total = d.total || 0;
        offset += 200;
        pages += 1;
      } while (offset < total && pages < 150);
      const nowD = new Date();
      const pad = (n) => String(n).padStart(2, "0");
      const stamp = `${nowD.getFullYear()}${pad(nowD.getMonth() + 1)}${pad(nowD.getDate())}-${pad(nowD.getHours())}${pad(nowD.getMinutes())}`;
      let blob;
      if (kind === "json") {
        blob = new Blob([JSON.stringify({ exported: new Date().toISOString(), filter: Object.fromEntries(tripHistQuery()), total, items: rows }, null, 2)], { type: "application/json" });
      } else {
        const cell = (v) => {
          let s = v == null ? "" : (typeof v === "object" ? JSON.stringify(v) : String(v));
          if (/^[=+\-@\t\r]/.test(s)) s = "'" + s;      // keep spreadsheets from evaluating it
          return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
        };
        const lines = [TRIP_EXPORT_COLS.join(",")].concat(rows.map((r) => TRIP_EXPORT_COLS.map((k) => cell(
          k === "time" ? new Date((r.ts || 0) * 1000).toISOString()
            : k === "check_label" ? tripHistLabel(r.check)
            : k === "result" ? (TRIP_RESULT_LABEL[r.action] || r.action)
            : r[k])).join(",")));
        blob = new Blob([lines.join("\r\n") + "\r\n"], { type: "text/csv" });
      }
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `tripwire-events-${stamp}.${kind}`;
      document.body.appendChild(a);
      a.click();
      setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
      if (window.twToast) window.twToast(`Exported ${formatNumber(rows.length)} event${rows.length === 1 ? "" : "s"} (${kind.toUpperCase()})`, "success");
    } catch (err) {
      showBanner(true, "Tripwire export: " + err.message);
    } finally {
      if (btn) { delete btn.dataset.busy; btn.disabled = !tripHist.total; }
    }
  }
  if (els.secTripHistCsv) els.secTripHistCsv.addEventListener("click", () => tripExport("csv"));
  if (els.secTripHistJson) els.secTripHistJson.addEventListener("click", () => tripExport("json"));

  // Defense Layers card: real state, not hardcoded green (audit #12)
  function refreshDefenseLayers() {
    fetchJSON("/api/system/services").then(d => {
      const byUnit = new Map((d.services || []).map(s => [s.unit, s]));
      const set = (id, ok) => {
        const el = document.getElementById(id);
        if (el) el.className = "dot " + (ok ? "dot-ok" : "dot-err");
      };
      set("dl-ufw-dot", (byUnit.get("ufw.service") || {}).active === "active");
      set("dl-crowdsec-dot", (byUnit.get("crowdsec.service") || {}).active === "active" &&
                            (byUnit.get("crowdsec-firewall-bouncer.service") || {}).active === "active");
      set("dl-suricata-dot", (byUnit.get("suricata.service") || {}).active === "active");
      set("dl-wireguard-dot", (byUnit.get("wg-quick@wg0.service") || {}).active === "active");
    }).catch(() => {});
  }
  setInterval(refreshDefenseLayers, 30000);
  refreshDefenseLayers();

  setInterval(refreshTripwire, 30000);
  refreshTripwire();

  // ---- Restore checklist (password + three ticks + optional note) ---------------
  const tripCkBoxes = () => Array.from(document.querySelectorAll("#sec-trip-checklist [data-trip-ck]"));
  function tripResolveReady() {
    const ok = tripCkBoxes().every((b) => b.checked) && !!(els.secTripPass && els.secTripPass.value);
    if (els.secTripResolveBtn) els.secTripResolveBtn.disabled = !ok;
    return ok;
  }
  tripCkBoxes().forEach((b) => b.addEventListener("change", tripResolveReady));
  if (els.secTripPass) els.secTripPass.addEventListener("input", tripResolveReady);
  if (els.secTripResolveBtn) els.secTripResolveBtn.addEventListener("click", async () => {
    if (!els.secTripPass.value) { els.secTripPass.focus(); return; }
    if (!tripResolveReady()) { const b = tripCkBoxes().find((x) => !x.checked); if (b) b.focus(); return; }
    if (!(await window.twConfirm("Resolve the trip and restore network access now?\nTriggered by: " +
        (els.secTripMsgReason && els.secTripMsgReason.textContent || "unknown") +
        (tripRec.phase === "recovery" ? "\n\nThis also ends recovery mode." : "") +
        "\n\nOnly resolve after investigating."))) return;
    const checklist = {};
    tripCkBoxes().forEach((b) => { checklist[b.dataset.tripCk] = b.checked; });
    const noteEl = document.getElementById("sec-trip-note");
    try {
      await postJSON("/api/security/tripwire/resolve", {
        password: els.secTripPass.value, checklist, note: noteEl ? noteEl.value : "",
      });
      els.secTripPass.value = "";
      if (noteEl) noteEl.value = "";
      tripCkBoxes().forEach((b) => { b.checked = false; });
      tripResolveReady();
      refreshTripwire();
    } catch (err) { showBanner(true, "Tripwire resolve: " + err.message); }
  });

  // ---- Recovery mode (Tripped -> Recovery -> Restored) ------------------------
  const recEl = (id) => document.getElementById("sec-trip-rec-" + id);
  const tripRec = { phase: "normal", expiresAt: 0, total: 0, timer: null, preview: null,
    previewAt: 0, previewBusy: false, localModel: "", localOnly: false, expiredPoll: 0 };

  function tripRecMsg(text, bad) {
    const m = recEl("msg");
    if (!m) return;
    m.textContent = text || "";
    m.hidden = !text;
    m.dataset.bad = bad ? "1" : "";
  }

  function tripRecLeft(s) {
    s = Math.max(0, Math.round(s));
    const h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60), x = s % 60;
    return (h ? h + ":" + String(m).padStart(2, "0") : String(m)) + ":" + String(x).padStart(2, "0");
  }

  function tripRecHosts(list, el, live) {
    if (!el) return;
    if (!list) { el.innerHTML = `<li class="muted">Loading …</li>`; return; }
    if (!list.length) { el.innerHTML = `<li class="muted">Nothing on the internet — the router keeps only DNS, time and WAN DHCP.</li>`; return; }
    el.innerHTML = list.map((h) => {
      const why = (h.why || []).join(" · ");
      let state = "";
      if (live) {
        const n = (h.v4 || 0) + (h.v6 || 0);
        state = n ? `<span class="trip-rec-ip">${n} addr</span>`
          : `<span class="trip-rec-ip is-bad" title="${esc(h.error || "no addresses")}">unresolved</span>`;
      }
      return `<li><span class="trip-rec-kind" data-kind="${h.kind === "notify" ? "notify" : "ai"}">${h.kind === "notify" ? "Push" : "AI"}</span>` +
        `<span class="trip-rec-host"><b>${esc(h.host)}${h.port && h.port !== 443 ? ":" + esc(h.port) : ""}</b><small>${esc(why)}</small></span>${state}</li>`;
    }).join("");
  }

  function tripRecLocal(local, el) {
    if (!el) return null;
    const loc = local || [];
    if (!loc.length) {
      el.innerHTML = `<p class="muted">No LAN model server is configured for the assistant (AI Assistant › Models &amp; providers), so the assistant needs the internet allowlist.</p>`;
      return null;
    }
    let first = null;
    el.innerHTML = loc.map((e) => {
      if (e.reachable && !first) first = e;
      const st = e.reachable ? `<span class="trip-rec-st" data-ok="1">reachable</span>`
        : (e.reachable === false ? `<span class="trip-rec-st" data-ok="0">unreachable</span>` : `<span class="trip-rec-st">not checked</span>`);
      return `<div class="trip-rec-model"><span class="trip-rec-model-name"><b>${esc(e.name || e.id || "Local model")}</b><span class="mono">${esc(e.url || "")}</span></span>${st}</div>`;
    }).join("") + (first
      ? `<p class="trip-rec-note" data-ok="1">A model on your LAN answers: the assistant can investigate <b>without any internet access</b>.</p>`
      : `<p class="trip-rec-note">No local model answers right now — the assistant will use the internet allowlist.</p>`);
    return first;
  }

  async function tripRecPreview(force) {
    if (tripRec.previewBusy || (!force && tripRec.preview && Date.now() - tripRec.previewAt < 60000)) return;
    tripRec.previewBusy = true;
    try {
      const d = await fetchJSON("/api/security/tripwire/recovery");
      if (d && d.ok && d.preview) { tripRec.preview = d.preview; tripRec.previewAt = Date.now(); }
    } catch (_) { /* keep the last preview */ }
    finally { tripRec.previewBusy = false; }
    if (tripRec.phase === "tripped") tripRecRenderIdle();
  }

  function tripRecRenderIdle() {
    const p = tripRec.preview;
    tripRecHosts(p ? p.hosts : null, recEl("allow"), false);
    const first = p ? tripRecLocal(p.local, recEl("local")) : null;
    if (!p && recEl("local")) recEl("local").innerHTML = `<span class="muted">Checking …</span>`;
    const wrap = recEl("lo-wrap");
    if (wrap) wrap.hidden = !first;
    if (!first && recEl("lo")) recEl("lo").checked = false;
    tripRec.localModel = first && first.models && first.models[0] ? first.models[0] : "";
  }

  function tripRecStopTimer() {
    if (tripRec.timer) { clearInterval(tripRec.timer); tripRec.timer = null; }
  }

  function tripRecTick() {
    const left = tripRec.expiresAt - Date.now() / 1000;
    const c = recEl("count");
    if (c) c.textContent = tripRecLeft(left);
    const sub = recEl("count-sub");
    if (sub) sub.textContent = left > 0 ? "left · then back to full block" : "expired · returning to full block …";
    const bar = recEl("bar");
    if (bar) bar.style.width = Math.max(0, Math.min(100, (left / (tripRec.total || 1)) * 100)) + "%";
    const card = recEl("card");
    if (card) card.dataset.low = left < 300 ? "1" : "";
    if (left <= 0) {
      // the engine expires it within ~15 s; poll until the phase changes
      if (Date.now() - tripRec.expiredPoll > 5000) { tripRec.expiredPoll = Date.now(); refreshTripwire(); }
    }
  }

  function renderTripRecovery(d) {
    const card = recEl("card");
    if (!card) return;
    const r = d.recovery || {};
    const phase = d.phase || (d.tripped ? "tripped" : "normal");
    tripRec.phase = phase;
    card.hidden = phase === "normal";
    if (phase === "normal") { tripRecStopTimer(); tripRecMsg(""); return; }
    const x = phase === "recovery" ? r.recovery : null;
    card.dataset.phase = x ? "recovery" : "tripped";
    recEl("idle").hidden = !!x;
    recEl("active").hidden = !x;
    const badge = recEl("badge");
    if (!x) {
      tripRecStopTimer();
      badge.dataset.state = "off";
      badge.textContent = "Not started";
      const last = r.last;
      const how = { expired: "expired", ended: "ended", "new-event": "closed by a new blocking event", cleanup: "cleaned up", resolved: "resolved" };
      recEl("hint").textContent = last && last.ended
        ? `Last window ${how[last.how] || last.how} ${formatRelative(last.ended)}${last.by && last.by !== "engine" ? " by " + last.by : ""} — the full block is in force`
        : "Investigate with the assistant while the LAN stays contained";
      tripRecRenderIdle();
      tripRecPreview(false);
      return;
    }
    tripRec.expiresAt = Date.now() / 1000 + (x.remaining || 0);
    tripRec.total = Math.max(60, (x.expires || 0) - (x.started || 0));
    tripRec.localOnly = !!x.local_only;
    badge.dataset.state = "on";
    badge.textContent = "Active";
    recEl("hint").textContent = `Started by ${x.by || "admin"} ${formatRelative(x.started)} · full block again at ${formatTime(x.expires)}`;
    tripRecHosts(x.hosts || [], recEl("allow2"), true);
    const dns = x.dns || {};
    const blocked = (dns.blocked || []).map((b) => b.host);
    recEl("dns").innerHTML = (dns.state === "restricted"
      ? "DNS: only these names resolve — every other lookup is refused."
      : `<b>DNS is not restricted</b> (${esc(dns.detail || dns.state || "unknown")}); the firewall allowlist still applies.`) +
      (blocked.length ? ` Blocked by your DNS blocklists: ${esc(blocked.join(", "))}.` : "");
    recEl("dns").dataset.bad = dns.state === "restricted" ? "" : "1";
    const first = tripRecLocal(x.local, recEl("local2"));
    tripRec.localModel = first && first.models && first.models[0] ? first.models[0] : "";
    const ext = (x.extended || []).map((e) => `+${e.minutes} min by ${e.by}`);
    const meta = [];
    if (x.local_only) meta.push("Local model only: no AI provider on the internet is allowlisted.");
    if (ext.length) meta.push("Extended: " + ext.join(", ") + ".");
    if (r.rules_present === false) meta.push("Recovery rules are missing — the engine re-applies them within 15 s.");
    meta.push("Started " + formatDateTime(x.started) + (x.session_id ? " · incident session ready in the assistant" : "") + ".");
    recEl("meta").textContent = meta.join(" ");
    tripRecTick();
    if (!tripRec.timer) tripRec.timer = setInterval(tripRecTick, 1000);
  }

  function tripRecOpenAssistant(res) {
    const brief = (res && res.brief) || {};
    if (typeof window.twAsk !== "function") {
      tripRecMsg("The assistant panel isn't available here (admins only, with the AI assistant installed).", true);
      return;
    }
    try {
      if (res.session_id && window.twAgent && window.twAgent.setSession) window.twAgent.setSession(res.session_id);
      if (tripRec.localOnly && tripRec.localModel && window.twAgent && window.twAgent.setModel) window.twAgent.setModel(tripRec.localModel);
    } catch (_) { /* the panel falls back to its current session/model */ }
    window.twAsk({ text: brief.text || "", context: "Security › Tripwire — recovery mode (incident brief)" });
    tripRecMsg((res.session_id ? `Incident brief pre-filled in the assistant (session “${brief.title || "Tripwire incident"}”). ` : "Incident brief pre-filled in the assistant. ") +
      "Nothing was sent: review it, then press Send." + (res.session_error ? " (No titled session: " + res.session_error + ")" : ""));
  }

  const recStart = recEl("start");
  if (recStart) recStart.addEventListener("click", async () => {
    const pass = recEl("pass");
    if (!pass.value) { pass.focus(); return; }
    const minutes = parseInt(recEl("min").value, 10) || 60;
    const localOnly = !!(recEl("lo") && recEl("lo").checked && !recEl("lo-wrap").hidden);
    const hosts = ((tripRec.preview || {}).hosts || []).filter((h) => !localOnly || h.kind === "notify").map((h) => h.host);
    if (!(await window.twConfirm(`Start a ${minutes}-minute recovery window?\n\nThe LAN stays cut off from the internet. The router may additionally reach (HTTPS): ${hosts.join(", ") || "nothing on the internet"}; DNS answers only these names.\nWhen the timer runs out it returns to the tripped policy (DNS, time and push only) on its own.`))) return;
    recStart.disabled = true;
    tripRecMsg("Starting recovery …");
    try {
      const res = await postJSON("/api/security/tripwire/recovery/start", { password: pass.value, minutes, local_only: localOnly });
      pass.value = "";
      tripRec.localOnly = localOnly;
      await refreshTripwire();
      tripRecOpenAssistant(res);
    } catch (err) {
      tripRecMsg("Recovery not started: " + err.message, true);
    } finally { recStart.disabled = false; }
  });
  const recAsk = recEl("ask");
  if (recAsk) recAsk.addEventListener("click", async () => {
    recAsk.disabled = true;
    try { tripRecOpenAssistant(await postJSON("/api/security/tripwire/recovery/brief", {})); }
    catch (err) { tripRecMsg("Couldn't prepare the brief: " + err.message, true); }
    finally { recAsk.disabled = false; }
  });
  document.querySelectorAll("#sec-trip-rec-card [data-trip-extend]").forEach((b) => b.addEventListener("click", async () => {
    b.disabled = true;
    try {
      await postJSON("/api/security/tripwire/recovery/extend", { minutes: parseInt(b.dataset.tripExtend, 10) });
      tripRecMsg(`Extended by ${b.dataset.tripExtend} minutes.`);
      refreshTripwire();
    } catch (err) { tripRecMsg("Not extended: " + err.message, true); }
    finally { b.disabled = false; }
  }));
  const recEnd = recEl("end");
  if (recEnd) recEnd.addEventListener("click", async () => {
    if (!(await window.twConfirm("End recovery now?\n\nThe router's AI allowlist closes and the full block returns: the router may only reach DNS, time and your push server again. The LAN stays cut off from the internet until you resolve the trip."))) return;
    recEnd.disabled = true;
    try {
      await postJSON("/api/security/tripwire/recovery/end", {});
      tripRecMsg("Recovery ended — back to the full block.");
      refreshTripwire();
    } catch (err) { tripRecMsg("Couldn't end recovery: " + err.message, true); }
    finally { recEnd.disabled = false; }
  });

  function bindCanaryActions() {
    const libsCheck = document.getElementById("sec-canary-libs-check");
    const libsUpdate = document.getElementById("sec-canary-libs-update");
    if (libsCheck) libsCheck.addEventListener("click", async () => {
      libsCheck.disabled = true;
      try {
        await postJSON("/api/security/canary/libs/check", {});
        decSay("Checking the honeypot libraries…");
      } catch (err) {
        showBanner(true, "Honeypot libraries: " + err.message);
      }
      await refreshCanary();
    });
    if (libsUpdate) libsUpdate.addEventListener("click", async () => {
      const specs = (libsUpdate.dataset.specs || "").split(" ").filter(Boolean);
      if (!specs.length) return;
      if (!(await window.twConfirm(`Update the honeypot libraries?\n\n${specs.join("\n")}\n\nA backup is taken and the new versions are tested on a copy first (127.0.0.1, test SSH login and Redis command). Then the canary restarts with them (a few seconds without emulators) and is checked on the WAN; on any failure the backup is restored automatically.`))) return;
      libsUpdate.disabled = true;
      try {
        await postJSON("/api/security/canary/libs/update", { confirm: true });
        decSay("Updating the honeypot libraries…");
      } catch (err) {
        showBanner(true, "Honeypot libraries: " + err.message);
      }
      await refreshCanary();
    });
    const instGo = document.getElementById("sec-canary-install-go");
    const instRecheck = document.getElementById("sec-canary-install-recheck");
    if (instRecheck) instRecheck.addEventListener("click", async () => {
      instRecheck.disabled = true;
      try { await refreshCanaryInstall(); } finally { instRecheck.disabled = false; }
    });
    if (instGo) instGo.addEventListener("click", async () => {
      const d = canaryInstall.data || {};
      const v = d.versions || {};
      const ports = canaryInstallPorts(d);
      if (!(await window.twConfirm(
        `This downloads OpenCanary ${v.opencanary || ""} and scapy ${v.scapy || ""} from PyPI, creates the opencanary system user and the opencanary service, ` +
        `and opens the decoy ports ${ports || "of the canary"} on the WAN IPv4 address only (IPv6 and the LAN stay closed).\n\n` +
        `Every internet source that touches them is banned for 1 year and reported to tuxwall.org while community reporting is on.\n\n` +
        `It takes a few minutes. If a step fails, the install undoes itself: no WAN port stays open and the service is not enabled.`,
        { title: "Install the canaries?", ok: "Install canaries" }))) return;
      instGo.disabled = true;
      canaryInstall.busy = true;
      try {
        const r = await postJSON("/api/security/canary/install", { confirm: true });
        if (canaryInstall.data) canaryInstall.data.job = r.job || canaryInstall.data.job;
        decSay(r.started ? "Installing the canaries…" : "A canary install is already running.");
      } catch (err) {
        showBanner(true, "Install canaries: " + err.message);
      }
      canaryInstall.busy = false;
      await refreshCanaryInstall();
    });
    els.secCanaryToggle.addEventListener("click", async () => {
      const enabling = els.secCanaryToggle.dataset.on !== "1";
      if (enabling && !(await window.twConfirm("Enable the deception canary? Starts the emulators (SSH 22, VNC 5900, MSSQL 1433, Redis 6379) on the WAN IPv4 address and opens IPv4 WAN rules only for the ports they bind."))) return;
      if (!enabling && !(await window.twConfirm("Disable the deception canary? Stops the emulators and closes their WAN ports (the tarpit is unaffected)."))) return;
      els.secCanaryToggle.disabled = true;
      try {
        await postJSON("/api/security/canary/config", { enabled: enabling });
        await refreshCanary();
        decSay(`Canary ${enabling ? "enabled" : "disabled"}.`);
      } catch (err) {
        showBanner(true, "Canary: " + err.message);
      } finally {
        els.secCanaryToggle.disabled = false;
      }
    });
  }

  function bindHoneypotActions() {
    const applyConf = async (extra = {}) => {
      const ports = (els.secHoneyPorts.value || "")
        .split(/[\s,;]+/).map((s) => parseInt(s, 10)).filter((n) => n > 0 && n < 65536);
      if (!ports.length) {
        showBanner(true, "Honeypot: enter at least one port");
        return;
      }
      els.secHoneyApply.disabled = true;
      try {
        await postJSON("/api/security/honeypot/config", {
          ports,
          auto_ban: els.secHoneyAutoban.checked,
          ban_threshold: parseInt(els.secHoneyThreshold.value, 10) || 1,
          ...extra,
        });
        showBanner(false, "");
        decFormDirty = false;
        await refreshHoneypot();
        decSay("Honeypot settings saved and applied.");
      } catch (err) {
        showBanner(true, "Honeypot: " + err.message);
      } finally {
        els.secHoneyApply.disabled = false;
      }
    };
    [els.secHoneyPorts, els.secHoneyAutoban, els.secHoneyThreshold].forEach((el) => {
      el.addEventListener(el.type === "checkbox" ? "change" : "input", () => { decFormDirty = true; });
    });
    els.secHoneyPorts.addEventListener("keydown", (e) => {
      if (e.key === "Enter") { e.preventDefault(); applyConf(); }
    });
    els.secHoneyApply.addEventListener("click", () => applyConf());
    const honeyToggle = async (enabling) => {
      if (enabling && !(await window.twConfirm("Enable the honeypot? It binds the listed decoy ports on the WAN addresses (IPv4 + IPv6, the WAN interface is detected automatically), opens WAN allow rules only for the ports it bound, and traps anything that connects. Catches are banned locally if auto-ban is on and reported to the community while reporting is on."))) return;
      if (!enabling && !(await window.twConfirm("Disable the honeypot? Stops the tarpit and closes its WAN allow rules (the canary is unaffected)."))) return;
      await applyConf({ enabled: enabling });
    };
    els.secHoneyToggle.addEventListener("click", () => honeyToggle(els.secHoneyToggle.dataset.on !== "1"));
    // the prompt card's button is the same Enable (same confirm, same route, same firewall snapshot)
    const promptOn = document.getElementById("dec-honey-prompt-on");
    if (promptOn) promptOn.addEventListener("click", () => honeyToggle(true));
  }

  // ===================== TRAFFIC MONITOR =====================
  const TM_LIMIT = 100;
  let tmPaused = false;
  let tmFilter = "all";
  let tmEntries = [];
  let tmInterval = null;

  function tmBadge(type) {
    switch (type) {
      case "fw-block":  return '<span class="tm-badge tm-badge-block">FW Block</span>';
      case "fw-allow":  return '<span class="tm-badge tm-badge-allow">FW Allow</span>';
      case "dns-block": return '<span class="tm-badge tm-badge-dns">DNS Block</span>';
      default:          return '<span class="tm-badge">' + esc(type) + '</span>';
    }
  }

  function tmRowClass(type) {
    if (type === "fw-block")  return "tm-row-block";
    if (type === "dns-block") return "tm-row-dns";
    if (type === "fw-allow")  return "tm-row-allow";
    return "";
  }

  function tmDirection(dir) {
    return dir === "in"
      ? '<span class="tm-dir tm-dir-in">↓ IN</span>'
      : '<span class="tm-dir tm-dir-out">↑ OUT</span>';
  }

  function renderTrafficMonitor() {
    const body = document.getElementById("tm-body");
    if (!body) return;
    const visible = tmFilter === "all"
      ? tmEntries
      : tmEntries.filter(e => e.type === tmFilter);
    if (!visible.length) {
      body.innerHTML = '<tr><td colspan="6" class="empty">No events yet — traffic will appear as connections are made or blocked.</td></tr>';
      document.getElementById("tm-count").textContent = "";
      return;
    }
    body.innerHTML = visible.slice(0, TM_LIMIT).map(e => {
      const ts = e.ts ? e.ts.replace("T", " ").substring(0, 19).replace("+", " +") : "—";
      const src = e.src ? `<span class="mono">${esc(e.src)}</span>` : '<span class="muted">—</span>';
      const dst = e.dst
        ? (e.proto === "DNS" ? `<span class="mono tm-domain">${esc(e.dst)}</span>` : `<span class="mono">${esc(e.dst)}</span>`)
        : '<span class="muted">—</span>';
      const proto = e.port
        ? `<span class="mono">${esc(e.proto)}/${esc(e.port)}</span>`
        : (e.proto ? `<span class="mono">${esc(e.proto)}</span>` : '<span class="muted">—</span>');
      return `<tr class="${tmRowClass(e.type)}">
        <td class="mono tm-ts">${esc(ts)}</td>
        <td>${tmBadge(e.type)}</td>
        <td>${tmDirection(e.direction || "in")}</td>
        <td>${src}</td>
        <td>${dst}</td>
        <td>${proto}</td>
      </tr>`;
    }).join("");
    document.getElementById("tm-count").textContent = `${visible.length} events`;
  }

  async function refreshTrafficMonitor() {
    if (tmPaused) return;
    if (document.hidden) return;
    try {
      const d = await fetchJSON("/api/traffic-monitor");
      if (!d.ok) return;
      tmEntries = d.entries || [];
      renderTrafficMonitor();
      document.getElementById("tm-status").textContent =
        `Last updated ${new Date().toLocaleTimeString()} · auto-refresh every 15s`;
    } catch (e) {
      document.getElementById("tm-status").textContent = "Error fetching traffic data: " + e.message;
    }
  }

  function initTrafficMonitor() {
    // Filter buttons
    document.getElementById("tm-filter-btns").addEventListener("click", (e) => {
      const btn = e.target.closest("[data-tm-filter]");
      if (!btn) return;
      tmFilter = btn.dataset.tmFilter;
      document.querySelectorAll("[data-tm-filter]").forEach(b =>
        b.classList.toggle("active", b === btn));
      renderTrafficMonitor();
    });

    // Pause/resume
    document.getElementById("tm-pause-btn").addEventListener("click", () => {
      tmPaused = !tmPaused;
      document.getElementById("tm-pause-btn").textContent = tmPaused ? "▶ Resume" : "⏸ Pause";
      document.getElementById("tm-status").textContent = tmPaused
        ? "Paused — click Resume to continue"
        : "Resuming…";
      if (!tmPaused) refreshTrafficMonitor();
    });

    refreshTrafficMonitor();
    if (tmInterval) clearInterval(tmInterval);
    tmInterval = setInterval(refreshTrafficMonitor, 15000);
  }

  // ===================== DIAGNOSE TOOL =====================
  async function runDiagnose() {
    const target = (document.getElementById("diag-target").value || "").trim();
    if (!target) return;
    const btn = document.getElementById("diag-btn");
    const out = document.getElementById("diag-results");
    btn.disabled = true;
    btn.textContent = "Checking…";
    out.hidden = false;
    out.innerHTML = '<div class="diag-loading">Checking ' + esc(target) + '…</div>';
    try {
      const d = await postJSON("/api/diagnose", { target });
      if (!d.ok) {
        out.innerHTML = `<div class="diag-error">${esc(d.error || "Unknown error")}</div>`;
        return;
      }
      const overallClass = d.blocked ? "diag-overall-blocked" : "diag-overall-ok";
      const overallText = d.blocked ? "⚠ Something is blocking " + esc(d.target) : "✓ No blocks found for " + esc(d.target);
      out.innerHTML = `
        <div class="diag-overall ${overallClass}">${overallText}</div>
        <div class="diag-checks">
          ${(d.results || []).map(r => {
            const cls = r.blocked === true ? "diag-check-blocked"
                      : r.blocked === false ? "diag-check-ok"
                      : "diag-check-unknown";
            const icon = r.blocked === true ? "🔴" : r.blocked === false ? "🟢" : "⚪";
            return `<div class="diag-check ${cls}">
              <div class="diag-check-head">
                <span class="diag-check-icon">${icon}</span>
                <span class="diag-check-name">${esc(r.check)}</span>
              </div>
              <div class="diag-check-detail">${esc(r.detail)}</div>
              ${r.action ? `<div class="diag-check-action">→ ${esc(r.action)}</div>` : ""}
            </div>`;
          }).join("")}
        </div>`;
    } catch (e) {
      out.innerHTML = `<div class="diag-error">Request failed: ${esc(e.message)}</div>`;
    } finally {
      btn.disabled = false;
      btn.textContent = "Check";
    }
  }

  // ---- IP hover card positioning ----
  function positionHoverCard(e) {
    const card = document.getElementById("ip-hover-card");
    if (!card || card.hidden) return;
    const vw = window.innerWidth, vh = window.innerHeight;
    const cw = card.offsetWidth || 260, ch = card.offsetHeight || 180;
    let x = e.clientX + 14, y = e.clientY + 14;
    if (x + cw > vw - 10) x = e.clientX - cw - 10;
    if (y + ch > vh - 10) y = e.clientY - ch - 10;
    card.style.left = x + "px";
    card.style.top  = y + "px";
  }

  // ---- ISP batch lookup via ip-api.com (free, no key) ----
  async function fetchIspInfo(ipList, tablePrefix) {
    if (!ipList || !ipList.length) return;
    // ip-api.com free tier is HTTP-only; browsers block it as mixed content
    // on HTTPS pages. Skip silently there -- snapshot ISP data from the
    // server-side DB-IP database already covers most rows.
    if (window.location.protocol === "https:") return;
    const ips = ipList.slice(0, 50).map(i => ({ query: i.ip, fields: "query,org,hosting" }));
    try {
      const resp = await fetch("http://ip-api.com/batch?fields=query,org,hosting", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(ips),
      });
      if (!resp.ok) return;
      const data = await resp.json();
      data.forEach(r => {
        const id = `isp-${(r.query || "").replace(/\./g, "-")}`;
        const el = document.getElementById(id);
        if (!el) return;
        const hosting = r.hosting ? " · <span class='ip-hosting-badge'>Hosting</span>" : "";
        el.innerHTML = r.org ? `${esc(r.org)}${hosting}` : "";
      });
    } catch (_) { /* ip-api unreachable, skip silently */ }
  }

  function initDiagnose() {
    document.getElementById("diag-btn").addEventListener("click", runDiagnose);
    document.getElementById("diag-target").addEventListener("keydown", (e) => {
      if (e.key === "Enter") runDiagnose();
    });
  }

  function renderAiSummary(d) {
    if (!d.ok) {
      if (d.error === "not_configured") {
        els.secAiSummary.innerHTML = `<span class="muted">${esc(d.hint || "AI summaries not configured.")}</span>`;
      } else {
        els.secAiSummary.innerHTML = `<span class="text-err">Error: ${esc(d.error)}${d.detail ? " \u2014 " + esc(d.detail) : ""}</span>`;
      }
      return;
    }
    const lines = (d.summary || "").trim().split("\n");
    let html = "";
    let inCmd = false;
    lines.forEach((l) => {
      let t = l.trim().replace(/\*\*/g, "").replace(/^#{1,3}\s*/, "").replace(/`/g, "").replace(/^\*\s*/, "").trim();
      if (!t) return;
      if (/^(bash|sh|shell|zsh)$/i.test(t)) return;
      if (/^```|^~~~/.test(t)) {
        inCmd = !inCmd;
        if (inCmd) html += '<pre class="ai-cmd">';
        else html += "</pre>";
        return;
      }
      const isCmd = /^(ufw |sudo |nft |iptables |cscli |systemctl )/.test(t);
      if (/^commands:?$/i.test(t)) {
        html += '<div class="ai-cmd-label">Commands:</div>';
        return;
      }
      if (isCmd) {
        if (!inCmd) { html += '<pre class="ai-cmd">'; inCmd = true; }
        html += esc(t) + "\n";
        return;
      }
      if (inCmd) { html += "</pre>"; inCmd = false; }
      if (/^\d+[.)]/.test(t)) {
        t = t.replace(/^\d+[.)]\s*/, "");
        html += `<div class="ai-li">${esc(t)}</div>`;
      } else if (/^[-*\u2022]/.test(t)) {
        html += `<div class="ai-li">${esc(t.replace(/^[-*\u2022]\s*/, ""))}</div>`;
      } else if (/^top action:/i.test(t)) {
        html += `<div class="ai-top">${esc(t)}</div>`;
      } else {
        html += `<div>${esc(t)}</div>`;
      }
    });
    if (inCmd) html += "</pre>";
    const cmds = d.commands || [];
    if (cmds.length) {
      html += '<div class="ai-cmd-label">Commands:</div><pre class="ai-cmd">'
        + cmds.map((c) => esc(c)).join("\n")
        + "</pre>";
    }
    els.secAiSummary.innerHTML = html;
    els.secAiStatus.textContent = (d.model || "") + " \u00b7 Generated " + formatRelative(d.generated_at);
  }

  function populateAiModelSelect(models, configured) {
    const sel = els.secAiModel;
    sel.innerHTML = "";
    const list = models.slice();
    if (configured && list.indexOf(configured) === -1) list.unshift(configured);
    if (!list.length) {
      const o = document.createElement("option");
      o.value = "";
      o.textContent = configured || "no models";
      sel.appendChild(o);
      return;
    }
    list.forEach((m) => {
      const o = document.createElement("option");
      o.value = m;
      o.textContent = m;
      if (m === configured) o.selected = true;
      sel.appendChild(o);
    });
  }



  let _secBanAvailInFlight = null;

  function updateSecBanAvailability() {
    // Coalesce overlapping probes from view switches and the 15s poll.
    if (_secBanAvailInFlight) return _secBanAvailInFlight;
    _secBanAvailInFlight = (async () => {
      // One compact call is enough for the inline Ban/Unban state. Fall back
      // to the two full endpoints only when the compact route is not there yet
      // (rolling restart / older backend).
      let compact = null;
      try {
        compact = await fetchJSON("/api/crowdsec/ban-state");
      } catch (_) {
        compact = null;
      }

      let up = false;
      const banned = new Set();
      if (compact && typeof compact.ok === "boolean") {
        up = !!compact.ok;
        (compact.ips || []).forEach((ip) => banned.add(ip));
      } else {
        const [cs, bl] = await Promise.allSettled([
          fetchJSON("/api/crowdsec"),
          fetchJSON("/api/crowdsec/blocklist"),
        ]);
        up = cs.status === "fulfilled" && !!cs.value.ok;
        // Banned = permanent banlist entries AND any active local decision,
        // so timed bans (custom/local-ban) also flip the button to "remove".
        if (bl.status === "fulfilled") {
          (bl.value.entries || []).forEach((e) => banned.add(e.value));
        }
        if (cs.status === "fulfilled" && cs.value.ok) {
          (cs.value.decisions || []).forEach((d) => {
            if (d.ip && d.type !== "unban") banned.add(d.ip);
          });
        }
      }
      state.secCrowdsecUp = up;
      state.secBannedIps = banned;
      if (!up) setSecBanStatus("CrowdSec unavailable");
      if (els.secIpsBody.rows.length) refreshSecurity();
    })().finally(() => {
      _secBanAvailInFlight = null;
    });
    return _secBanAvailInFlight;
  }

  function setSecBanStatus(text) {
    els.secBanStatus.textContent = text || "";
  }

  // ---- Community ban reporting (tuxwall.org) ----



  // ---- Local bans (CrowdSec) --------------------------------------------
  // All bans from this dashboard are LOCAL decisions on this firewall and
  // are never reported to tuxwall.org - the community ban list is built
  // exclusively from canary/honeypot evidence, never user judgment.
  // - duration "perm" -> permanent file-backed banlist entry (1y)
  // - anything else    -> timed local decision (tagged custom/local-ban)

  async function banCrowdsec(ip, duration) {
    const data = duration === "perm"
      ? await postJSON("/api/crowdsec/blocklist/add", { entry: ip })
      : await postJSON("/api/crowdsec/ban", { ip, duration });
    if (!data.ok) throw new Error(data.error || "Ban failed");
    return data;
  }

  async function unbanCrowdsec(ip) {
    // The backend remove handles both kinds: file entries take the full
    // path (file line + decision), timed local bans fall back to plain
    // decision deletion.
    const data = await postJSON("/api/crowdsec/blocklist/remove", { entry: ip });
    if (!data.ok) throw new Error(data.error || "Unban failed");
    return data;
  }

  // ---- Ban duration modal (Top Attackers + Community Bans) -------------

  const csBanCtx = { ips: [] };

  function openCsBanModal(ipOrIps) {
    const ips = Array.isArray(ipOrIps) ? ipOrIps : [ipOrIps];
    if (!ips.length) return;
    csBanCtx.ips = ips;
    els.csBanTitle.textContent = ips.length > 1
      ? `Ban ${ips.length} IPs via CrowdSec`
      : "Ban via CrowdSec";
    els.csBanTarget.textContent = ips.length > 1
      ? `${ips.length} IPs`
      : ips[0];
    els.csBanStatus.textContent = "";
    els.csBanConfirm.disabled = false;
    els.csBanModal.hidden = false;
  }

  function closeCsBanModal() {
    els.csBanModal.hidden = true;
  }

  async function confirmCsBan() {
    const duration = els.csBanDuration.value;
    const label = duration === "perm" ? "permanent banlist entry" : duration;
    const ips = csBanCtx.ips;
    els.csBanConfirm.disabled = true;
    let ok = 0;
    let failed = 0;
    for (const ip of ips) {
      try {
        await banCrowdsec(ip, duration);
        state.secBannedIps.add(ip);
        ok++;
        if (ips.length > 1) {
          els.csBanStatus.textContent = `Banned ${ok}/${ips.length} (${ip}, ${label}).`;
        }
      } catch (err) {
        failed++;
        els.csBanStatus.textContent = `Failed on ${ip}: ${err.message}`;
      }
    }
    els.csBanConfirm.disabled = false;
    if (!failed) {
      closeCsBanModal();
      setSecBanStatus(ips.length === 1
        ? `Banned ${ips[0]} locally (${label}). Never reported to tuxwall.org.`
        : `Banned ${ok} IPs locally (${label}). Never reported to tuxwall.org.`);
      refreshSecurity();
      refreshCrowdsec();
      refreshCustomBlocklist();
    }
  }

  function bindCsBanModal() {
    // Guard: if the modal markup is ever missing/misplaced, skip binding
    // rather than killing the whole boot chain (a null addEventListener here
    // once bricked the dashboard - no login gate, no logout).
    if (!els.csBanModal || !els.csBanConfirm) return;
    els.csBanConfirm.addEventListener("click", confirmCsBan);
    els.csBanCancel.addEventListener("click", closeCsBanModal);
    els.csBanClose.addEventListener("click", closeCsBanModal);
    els.csBanModal.addEventListener("click", (e) => {
      if (e.target === e.currentTarget) closeCsBanModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !els.csBanModal.hidden) closeCsBanModal();
    });
  }


  function bindSecurityBans() {
    els.secIpsBody.addEventListener("click", async (e) => {
      const banBtn = e.target.closest(".sec-ban");
      const unbanBtn = e.target.closest(".sec-unban");
      if (!banBtn && !unbanBtn) return;
      const btn = banBtn || unbanBtn;
      const ip = btn.dataset.ip;
      if (banBtn) {
        // Duration choice first - never an instant ban.
        openCsBanModal(ip);
        return;
      }
      btn.disabled = true;
      try {
        await unbanCrowdsec(ip);
        state.secBannedIps.delete(ip);
        setSecBanStatus(`Removed the local ban for ${ip}.`);
        // One re-render, no availability chain: the outcome is already
        // known locally, so the button flips on the next security fetch.
        refreshSecurity();
      } catch (err) {
        setSecBanStatus(`Failed: ${err.message}`);
      } finally {
        btn.disabled = false;
      }
    });

    // Repeat-offender auto-ban (3.6.0, replaced "Ban top 25"): admin only
    els.secAutoban.addEventListener("change", () => saveAutoban({ enabled: els.secAutoban.checked }));
    els.secAutobanThreshold.addEventListener("change", () => {
      const t = Number(els.secAutobanThreshold.value);
      const lo = Number(els.secAutobanThreshold.min) || 10, hi = Number(els.secAutobanThreshold.max) || 1000;
      if (!Number.isInteger(t) || t < lo || t > hi) {
        setSecBanStatus(`Threshold must be ${lo}-${hi}.`);
        return;
      }
      saveAutoban({ threshold: t });
    });


    // Modal close buttons
    document.getElementById("sec-countries-modal-close").onclick = () => {
      document.getElementById("sec-countries-modal").hidden = true;
    };
    document.getElementById("sec-ips-modal-close").onclick = () => {
      document.getElementById("sec-ips-modal").hidden = true;
    };
    // Close on backdrop click
    document.getElementById("sec-countries-modal").addEventListener("click", (e) => {
      if (e.target === e.currentTarget) e.currentTarget.hidden = true;
    });
    document.getElementById("sec-ips-modal").addEventListener("click", (e) => {
      if (e.target === e.currentTarget) e.currentTarget.hidden = true;
    });
  }

  function formatHandshake(ts) {
    if (!ts) return "never";
    return formatRelative(ts);
  }

  function renderWireguard(d) {
    if (!d.ok) {
      showBanner(true, d.error || "WireGuard stats unavailable");
      return;
    }
    state.wgData = d;
    els.wgUnconfigured.hidden = !!d.configured;
    els.wgConfigured.hidden = !d.configured;
    if (!d.configured) {
      // Setup form: clients get this router's LAN address as their DNS.
      const dns = els.wgSetupDns, def = (d.interface && d.interface.dns) || "";
      if (dns && def && !dns.value && !dns.dataset.lanFilled && document.activeElement !== dns) {
        dns.value = def;
        dns.dataset.lanFilled = "1";
      }
      return;
    }

    const iface = d.interface || {};
    els.wgState.textContent = iface.up ? "Connected" : "Stopped";
    els.wgState.style.color = iface.up ? "var(--green)" : "var(--red)";
    els.wgEndpoint.textContent = d.endpoint || "—";
    els.wgEndpoint.title = d.wan_ip ? `WAN IP ${d.wan_ip}` : "";
    els.wgPeers.textContent = formatNumber((d.peers || []).length);
    const totalTx = (d.peers || []).reduce((n, p) => n + (p.tx || 0), 0);
    const totalRx = (d.peers || []).reduce((n, p) => n + (p.rx || 0), 0);
    els.wgTransfer.textContent = `${formatBytes(totalRx)} ↓ / ${formatBytes(totalTx)} ↑`;

    const peers = d.peers || [];
    els.wgHint.textContent = iface.up
      ? `wg0 · ${iface.address || ""} · listening on UDP ${iface.listen_port || ""}`
      : "interface is stopped";
    els.wgPeersBody.innerHTML = peers.length
      ? peers.map((p) => {
          const last = p.last_handshake ? `<span class="peer-up">${formatHandshake(p.last_handshake)}</span>` : `never`;
          const rk = esc(p.public_key).slice(0, 10) + "…" + esc(p.public_key).slice(-8);
          return `
          <tr data-pk="${esc(p.public_key)}">
            <td><b>${esc(p.name)}</b><br><span class="mono muted">${rk}</span></td>
            <td class="mono">${esc(p.address || "—")}</td>
            <td class="mono">${esc(p.endpoint || "—")}</td>
            <td>${last}</td>
            <td class="mono">${formatBytes(p.rx || 0)} / ${formatBytes(p.tx || 0)}</td>
            <td><div class="wg-actions">
              ${actBtn("config", "Show WireGuard config", `data-pk="${esc(p.public_key)}"`, "wg-config-btn")}
              ${actBtn("edit", "Rename peer", `data-pk="${esc(p.public_key)}"`, "wg-rename-btn")}
              ${actBtn("delete", "Remove peer", `data-pk="${esc(p.public_key)}" data-name="${esc(p.name)}"`, "wg-remove-btn")}
            </div></td>
          </tr>`;
        }).join("")
      : `<tr><td colspan="6" class="empty">No clients yet. Click “Add Client” to create one.</td></tr>`;
    els.wgPeerNote.hidden = peers.length === 0;
  }

  async function refreshWireguard() {
    try {
      const data = await fetchJSON("/api/wireguard");
      renderWireguard(data);
    } catch (err) {
      showBanner(true, "WireGuard error: " + err.message);
    }
  }

  function wgShowModal(title, config) {
    els.wgModalTitle.textContent = title;
    els.wgModalText.value = config;
    els.wgModal.dataset.config = config;
    const qr = (typeof qrcode !== "undefined") && qrcode(0, "M");
    if (qr) {
      qr.addData(config);
      qr.make();
      els.wgQr.width = 240;
      els.wgQr.height = 240;
      const ctx = els.wgQr.getContext("2d");
      const img = qr.createDataURL(8, 4);
      const im = new Image();
      im.onload = () => {
        ctx.clearRect(0, 0, 240, 240);
        ctx.fillStyle = "#fff";
        ctx.fillRect(0, 0, 240, 240);
        ctx.drawImage(im, 0, 0, 240, 240);
      };
      im.src = img;
    } else {
      els.wgQr.width = 0;
      els.wgQr.height = 0;
    }
    els.wgModal.hidden = false;
  }

  function wgCloseModal() {
    els.wgModal.hidden = true;
  }

  async function wgAddClient() {
    const name = await window.twPrompt("A name helps you tell the clients apart.",
      { title: "Add WireGuard client", label: "Client name", value: "phone", placeholder: "e.g. Work laptop", maxlength: 40, ok: "Add client" });
    if (name === null) return;
    try {
      const data = await postJSON("/api/wireguard/peer/add", { name });
      await refreshWireguard();
      wgShowModal(`Config for ${data.name || "client"}`, data.config);
    } catch (err) {
      showBanner(true, "Add client: " + err.message);
    }
  }

  async function wgShowConfig(pk) {
    try {
      const data = await postJSON("/api/wireguard/peer/config", { public_key: pk });
      wgShowModal(`Config for ${data.name || "client"}`, data.config);
    } catch (err) {
      showBanner(true, "Config: " + err.message);
    }
  }

  async function wgRename(pk) {
    const row = els.wgPeersBody.querySelector(`tr[data-pk="${CSS.escape(pk)}"]`);
    const current = row ? row.querySelector("b").textContent : "client";
    const name = await window.twPrompt(`Rename the WireGuard client “${current}”.`,
      { title: "Rename client", label: "New name", value: current, maxlength: 40, ok: "Rename" });
    if (name === null) return;
    try {
      await postJSON("/api/wireguard/peer/rename", { public_key: pk, name });
      await refreshWireguard();
    } catch (err) {
      showBanner(true, "Rename: " + err.message);
    }
  }

  async function wgRemove(pk, name) {
    if (!(await window.twConfirm(`Remove client “${name}”? This immediately revokes its access.`))) return;
    try {
      await postJSON("/api/wireguard/peer/remove", { public_key: pk });
      await refreshWireguard();
    } catch (err) {
      showBanner(true, "Remove client: " + err.message);
    }
  }

  function bindWireguardActions() {
    if (els.ovWgToggle) els.ovWgToggle.addEventListener("click", toggleOverviewWireguard);

    els.wgSetupForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const btn = els.wgSetupBtn;
      btn.disabled = true;
      els.wgSetupError.textContent = "";
      try {
        const body = {
          address: els.wgSetupAddress.value.trim(),
          listen_port: parseInt(els.wgSetupPort.value, 10),
          dns: els.wgSetupDns.value.trim(),
          allowed_ips: els.wgSetupAllowed.value.trim(),
          endpoint: els.wgSetupEndpoint.value.trim(),
          keepalive: parseInt(els.wgSetupKeepalive.value, 10),
        };
        const data = await postJSON("/api/wireguard/setup", body);
        await refreshWireguard();
        if (data.public_key) {
          els.wgSetupError.textContent = "";
          window.twAlert(`WireGuard is set up. Server public key: ${data.public_key.slice(0, 12)}…\nAdd a client to generate a config to scan.`);
        }
      } catch (err) {
        els.wgSetupError.textContent = "Setup failed: " + err.message;
      } finally {
        btn.disabled = false;
      }
    });

    els.wgAddPeer.addEventListener("click", wgAddClient);

    els.wgPeersBody.addEventListener("click", (e) => {
      const btn = e.target.closest(".wg-config-btn, .wg-rename-btn, .wg-remove-btn");
      if (!btn) return;
      const pk = btn.dataset.pk;
      if (btn.classList.contains("wg-config-btn")) wgShowConfig(pk);
      else if (btn.classList.contains("wg-rename-btn")) wgRename(pk);
      else wgRemove(pk, btn.dataset.name);
    });

    els.wgModalClose.addEventListener("click", wgCloseModal);
    els.wgModalClose2.addEventListener("click", wgCloseModal);
    els.wgModal.addEventListener("click", (e) => {
      if (e.target === els.wgModal) wgCloseModal();
    });

    els.wgModalCopy.addEventListener("click", () => {
      const copied = () => {
        els.wgModalCopy.textContent = "Copied";
        setTimeout(() => { els.wgModalCopy.textContent = "Copy"; }, 1500);
      };
      els.wgModalText.select();
      let ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { /* ignore */ }
      if (!ok && navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(els.wgModalText.value).then(copied);
        return;
      }
      copied();
    });

    els.wgModalDownload.addEventListener("click", () => {
      const blob = new Blob([els.wgModalText.value], { type: "text/plain" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = `wireguard-${els.wgModalTitle.textContent.replace(/[^a-z0-9]+/gi, "-").toLowerCase()}.conf`;
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    });
  }

  function renderCrowdsec(d) {
    if (!d.ok) {
      showBanner(true, d.error || "CrowdSec stats unavailable");
      return;
    }
    const decisions = d.decisions || [];
    const bouncers = d.bouncers || [];
    const alerts = d.alerts || [];

    const activeBouncers = bouncers.filter((b) => !b.revoked).length;

    els.csActive.textContent = formatNumber(d.active_count != null ? d.active_count : decisions.length);
    els.csBans.textContent = formatNumber(d.bans_count != null ? d.bans_count : decisions.filter((x) => x.type === "ban").length);
    els.csBouncers.textContent = `${activeBouncers} / ${bouncers.length}`;
    els.csExpiring.textContent = formatNumber(decisions.filter((x) => x.expiring).length);

    state.csData = d;
    const shownDec = !csV.filter ? decisions : decisions.filter((x) =>
      csV.filter.k === "g" ? csGroup(x).id === csV.filter.v : (x.scenario || "unknown") === csV.filter.v);
    const fl = document.getElementById("cs-dec-filter");
    if (fl) {
      fl.hidden = !csV.filter;
      if (csV.filter) fl.querySelector("span").textContent = `Showing ${formatNumber(shownDec.length)} of ${formatNumber(decisions.length)}: ` +
        (csV.filter.k === "g" ? (CS_GROUPS.find((g) => g.id === csV.filter.v) || {}).label : csV.filter.v);
    }
    els.csDecisionsBody.innerHTML = shownDec.slice(0, CS_ROW_LIMIT).map((x) => `
      <tr>
        <td class="mono">${esc(x.ip || "—")}</td>
        <td class="mono">${esc(x.scenario || "—")}</td>
        <td><span class="badge ${x.type === "ban" ? "badge-err" : "badge-ok"}">${esc(x.type || "—")}</span></td>
        <td>${esc(x.origin || "—")}</td>
        <td>${csExpires(x)}</td>
      </tr>`).join("") + csMoreRow(shownDec.length, 5)
      || '<tr><td colspan="5" class="empty">No active decisions</td></tr>';

    csVizRender(decisions);

    els.csBouncersBody.innerHTML = bouncers.map((b) => `
      <tr>
        <td><b>${esc(b.name || "—")}</b></td>
        <td>${esc(b.type || "—")}</td>
        <td class="mono">${esc(b.version || "—")}</td>
        <td class="mono">${b.last_pull ? esc(b.last_pull) : "—"}</td>
        <td><span class="badge ${b.revoked ? "badge" : "badge-ok"}">${b.revoked ? "Revoked" : "Active"}</span></td>
      </tr>`).join("") || '<tr><td colspan="5" class="empty">No bouncers registered</td></tr>';

    els.csAlertsBody.innerHTML = alerts.map((a) => {
      const types = (a.decisions || []).map((x) => x.type).filter(Boolean);
      return `
      <tr>
        <td class="mono">${esc(a.created_at || "—")}</td>
        <td class="mono">${esc((a.scenario || "").replace(/^crowdsecurity\//, "") || "—")}</td>
        <td class="mono">${esc((a.source && a.source.value) || "—")}</td>
        <td>${formatNumber(a.events_count != null ? a.events_count : (a.events || []).length)}</td>
        <td>${types.length
          ? types.map((t) => `<span class="badge ${t === "ban" ? "badge-err" : "badge-ok"}">${esc(t)}</span>`).join(" ")
          : "—"}</td>
      </tr>`;
    }).join("") || '<tr><td colspan="5" class="empty">No alerts yet</td></tr>';
  }

  // ── CrowdSec > Decisions (3.6.x): bans at a glance ───────────────────────
  // All from the /api/crowdsec decisions already loaded (no extra request):
  // by source (origin + reason family), by reason, and added per day (by
  // "created"; only bans still active, so older days thin out as bans expire).
  // Click a source or reason to filter the Active Decisions table below.
  const CS_GROUPS = [
    { id: "traps", label: "Honeypot & canary traps", hint: "Caught connecting to a honeypot or canary port: this router's own, or another TuxWall router's through the community list", color: "--h-red",
      test: (x) => /^(honeypot|canary)\//.test(x.scenario || "") },
    { id: "detect", label: "CrowdSec detection", hint: "CrowdSec scenarios on this router (log analysis)", color: "--h-orange",
      test: (x) => x.origin === "crowdsec" },
    { id: "community", label: "CrowdSec community", hint: "Blocklists shared by the CrowdSec network (CAPI / lists)", color: "--h-pink",
      test: (x) => x.origin === "CAPI" || /^lists/.test(x.origin || "") },
    { id: "banlist", label: "Custom banlist", hint: "Addresses from your Custom Banlist file", color: "--h-purple",
      test: (x) => /custom-blocklist/.test(x.scenario || "") || x.origin === "cscli-import" },
    { id: "manual", label: "Manual & TuxWall list", hint: "Bans made by hand, and the TuxWall community list when automatic banning is on (both are tagged custom/local-ban)", color: "--h-amber",
      test: (x) => /local-ban/.test(x.scenario || "") },
    { id: "other", label: "Other", hint: "Any other origin", color: "--muted", test: () => true },
  ];
  const csV = { filter: null, chart: null, view: null, lkey: "" };
  function csGroup(x) { return CS_GROUPS.find((g) => g.test(x)); }
  function csExpires(x) {
    const ts = x.until_ts || (x.until ? Date.parse(x.until) / 1000 : null);
    if (!ts) return '<span class="muted">—</span>';
    const left = ts - Date.now() / 1000;
    const exact = new Date(ts * 1000).toLocaleString();
    const rel = left <= 0 ? "expired" : "in " + formatDuration(left).replace(/^(\d+d) 0h$/, "$1");
    return `<span class="cs-exp${left > 0 && left < 86400 ? " is-soon" : ""}" title="${esc(exact)}">${esc(rel)}</span>`;
  }
  function csVizRender(decs) {
    const n = decs.length;
    const byG = new Map(), byR = new Map();
    decs.forEach((x) => {
      const g = csGroup(x); byG.set(g.id, (byG.get(g.id) || 0) + 1);
      const r = x.scenario || "unknown"; byR.set(r, (byR.get(r) || 0) + 1);
    });
    const groups = CS_GROUPS.filter((g) => byG.get(g.id)).map((g) => ({ ...g, n: byG.get(g.id) })).sort((a, b) => b.n - a.n);
    document.getElementById("cs-viz-sub").textContent = n
      ? `${formatNumber(n)} active ban${n === 1 ? "" : "s"}: where they came from, why, and when they were added`
      : "No active bans";
    document.getElementById("cs-origin-bar").innerHTML = groups.map((g) =>
      `<i style="width:${((g.n / (n || 1)) * 100).toFixed(2)}%;--c:var(${g.color})" title="${esc(g.label)}: ${esc(formatNumber(g.n))}"></i>`).join("");
    document.getElementById("cs-origin-list").innerHTML = n ? groups.map((g) => `
      <li class="cs-origin${csV.filter && csV.filter.k === "g" && csV.filter.v === g.id ? " on" : ""}" data-cs-f="g:${esc(g.id)}" tabindex="0" role="button"
          style="--c:var(${g.color})" title="${esc(g.hint)}. Click to show only these in the table.">
        <i></i><span>${esc(g.label)}</span><b>${esc(formatNumber(g.n))}</b><span class="muted">${Math.round((g.n / n) * 100)} %</span></li>`).join("")
      : '<li class="empty empty-sm">No active bans: CrowdSec has nothing blocked right now.</li>';
    const reasons = [...byR.entries()].sort((a, b) => b[1] - a[1]);
    const top = reasons.slice(0, 7), rest = reasons.slice(7).reduce((a, [, c]) => a + c, 0), lead = top.length ? top[0][1] : 1;
    const row = (r, c, f) => `<li class="bla-row cs-reason${csV.filter && csV.filter.k === "r" && csV.filter.v === r ? " on" : ""}"${f ? ` data-cs-f="r:${esc(r)}" tabindex="0" role="button" title="Show only ${esc(r)} in the table"` : ""}>
        <span class="bla-name mono">${esc(r.replace(/^crowdsecurity\//, ""))}</span>
        <span class="bla-bar" aria-hidden="true"><i style="width:${Math.max(1.5, (c / lead) * 100).toFixed(1)}%"></i></span>
        <span class="bla-num"><b>${esc(formatNumber(c))}</b><span class="muted">${Math.round((c / (n || 1)) * 100)} %</span></span></li>`;
    document.getElementById("cs-reasons").innerHTML = top.map(([r, c]) => row(r, c, true)).join("") +
      (rest ? row(`${reasons.length - 7} other reasons`, rest, false) : "");
    csDaysRender(decs, groups);
    if (!csV.wired) {
      csV.wired = true;
      const go = (e) => {
        const el = e.target.closest("[data-cs-f]");
        if (!el) return;
        const [k, ...v] = el.dataset.csF.split(":");
        const val = v.join(":");
        csV.filter = csV.filter && csV.filter.k === k && csV.filter.v === val ? null : { k, v: val };
        if (state.csData) renderCrowdsec(state.csData);
      };
      document.getElementById("cs-dec-clear").addEventListener("click", () => {
        csV.filter = null;
        if (state.csData) renderCrowdsec(state.csData);
      });
      ["cs-origin-list", "cs-reasons"].forEach((id) => {
        const el = document.getElementById(id);
        el.addEventListener("click", go);
        el.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(e); } });
      });
    }
  }
  function csDaysRender(decs, groups) {
    const host = document.getElementById("cs-days-graph");
    if (!host || !window.TWChart) return;
    if (!csV.chart) {
      csV.chart = TWChart.create(host, { kind: "stack", label: "Active bans by the day they were added",
        empty: "No active bans with an added date.", yFormat: TWChart.fmt.count,
        tip: (i) => csDaysTip(i, false), describe: (i) => csDaysTip(i, true) });
      host.twChart = csV.chart;
    }
    const DAYS = 30, today = new Date(); today.setHours(0, 0, 0, 0);
    const t0 = today.getTime() / 1000 - (DAYS - 1) * 86400;
    const t = Array.from({ length: DAYS }, (_, i) => { const d = new Date(today); d.setDate(d.getDate() - (DAYS - 1 - i)); return d.getTime() / 1000; });
    const keys = groups.map((g) => ({ id: g.id, label: g.label, color: g.color }));
    const values = t.map(() => keys.map(() => 0));
    let older = 0, undated = 0;
    decs.forEach((x) => {
      const c = x.created ? Date.parse(x.created) / 1000 : NaN;
      if (!isFinite(c)) { undated++; return; }
      if (c < t0) { older++; return; }
      let i = DAYS - 1;
      while (i > 0 && c < t[i]) i--;
      const k = keys.findIndex((kk) => kk.id === csGroup(x).id);
      if (k >= 0) values[i][k]++;
    });
    csV.view = { t, keys, values };
    const any = values.some((r) => r.some((v) => v > 0));
    csV.chart.setData(any ? { x0: t[0], x1: t[DAYS - 1] + 86400, step: 86400, t, keys, values, spikes: [] } : null);
    const per = values.map((r) => r.reduce((a, b) => a + b, 0));
    const last7 = per.slice(-7).reduce((a, b) => a + b, 0), peak = Math.max(0, ...per), pi = per.indexOf(peak);
    document.getElementById("cs-days-strip").innerHTML = any
      ? `<span><b>${esc(formatNumber(per[DAYS - 1]))}</b> today</span><span><b>${esc(formatNumber(last7))}</b> in the last 7 days</span>` +
        `<span>busiest <b>${esc(formatNumber(peak))}</b> on ${esc(TWChart.fmt.day(t[pi]))}</span>` +
        (older ? `<span class="muted">${esc(formatNumber(older))} older bans not shown</span>` : "") +
        (undated ? `<span class="muted">${esc(formatNumber(undated))} without an added date</span>` : "")
      : "<span>No bans were added in the last 30 days that are still active.</span>";
  }
  function csDaysTip(i, plain) {
    const v = csV.view;
    if (!v || i < 0 || i >= v.t.length) return "";
    const when = TWChart.fmt.day(v.t[i]);
    const parts = v.keys.map((k, j) => [k, v.values[i][j]]).filter(([, c]) => c > 0);
    const sum = parts.reduce((a, [, c]) => a + c, 0);
    if (plain) return `${when}: ${sum} bans added` + (parts.length ? ", " + parts.map(([k, c]) => `${k.label} ${c}`).join(", ") : "");
    return `<div class="twc-tip-h">${esc(when)}</div><div class="twc-tip-total"><b>${esc(formatNumber(sum))}</b> added, still active</div>` +
      parts.map(([k, c]) => `<div class="twc-tip-row"><i style="--c:var(${k.color})"></i><span>${esc(k.label)}</span><b>${esc(formatNumber(c))}</b></div>`).join("");
  }

  // The decisions list is ~2 MB of HTML (thousands of bans); building it
  // every 30 s while the page is hidden caused 250-400 ms main-thread stalls.
  // switchView("crowdsec") refreshes on entry, so hidden refreshes are skipped.
  const CS_ROW_LIMIT = 500;
  const csOffscreen = () => state.activeView && state.activeView !== "crowdsec";

  async function refreshCrowdsec() {
    if (csOffscreen()) return;
    try {
      const data = await fetchJSON("/api/crowdsec");
      renderCrowdsec(data);
    } catch (err) {
      showBanner(true, "CrowdSec stats error: " + err.message);
    }
  }

  function csMoreRow(total, cols) {
    if (total <= CS_ROW_LIMIT) return "";
    const href = "https://tuxwall.org/bans";
    return `<tr class="cs-more-row"><td colspan="${cols}" class="muted" style="text-align:center">
      Showing the newest ${formatNumber(CS_ROW_LIMIT)} of ${formatNumber(total)} &middot;
      <a href="${esc(href)}" target="_blank" rel="noopener">search and page through all of them in Ban Management</a></td></tr>`;
  }

  function renderCustomBlocklist(d) {
    if (!d.ok) {
      if (els.cblStatus) els.cblStatus.textContent = d.error || "Banlist unavailable";
      return;
    }
    if (els.cblFile) els.cblFile.textContent = d.file || "";
    const entries = d.entries || [];
    els.cblEmpty.hidden = entries.length > 0;
    els.cblBody.innerHTML = entries.slice(0, CS_ROW_LIMIT).map((e) => {
      const timed = e.kind === "timed";
      const remaining = e.until_ts
        ? formatDuration(e.until_ts - Math.floor(Date.now() / 1000))
        : null;
      return `
      <tr>
        <td class="mono">${esc(e.value)}</td>
        <td>${timed
          ? '<span class="badge">Timed</span>'
          : '<span class="badge badge-ok">Permanent</span>'}</td>
        <td>${e.banned
          ? `<span class="badge badge-err">Banned${e.simulated ? " (simulated)" : ""}</span>`
          : '<span class="badge">Not active</span>'}</td>
        <td class="mono">${timed
          ? (remaining != null ? esc(remaining) : "—")
          : "1y"}</td>
        <td style="text-align:right">
          ${actBtn("delete", timed ? "Remove timed ban" : "Remove entry", `data-entry="${esc(e.value)}"`, "cbl-remove")}
        </td>
      </tr>`;
    }).join("") + csMoreRow(entries.length, 5);
    if (els.cblStatus) els.cblStatus.textContent = "";
  }

  async function refreshCustomBlocklist() {
    if (csOffscreen()) return;
    try {
      const data = await fetchJSON("/api/crowdsec/blocklist");
      renderCustomBlocklist(data);
    } catch (err) {
      if (els.cblStatus) els.cblStatus.textContent = "Error: " + err.message;
    }
  }

  // ---- Community bans (tuxwall.org) ------------------------------------
  // Deception-evidence only (enforced collector-side): every listed IP has
  // canary/honeypot proof. Banning from here is a local action; nothing
  // here ever flows back to tuxwall.org.

  const CBAN_SEV_RANK = { low: 1, medium: 2, high: 3, critical: 4 };
  const CBAN_PAGE = 25; // rows per chunk — keeps the table panel compact
  const CBAN_AUTO_KEY = "tuxwall-cban-auto";
  const communityBans = { data: null, filter: "all", shown: CBAN_PAGE, loadedAt: 0, auto: null };

  function readCbanAutoCache() {
    try {
      const v = JSON.parse(localStorage.getItem(CBAN_AUTO_KEY) || "null");
      if (v && typeof v.enabled === "boolean") return v;
    } catch (err) { /* ignore */ }
    return null;
  }

  // The two community switches (report catches / use community bans) live
  // in the shared module (community-settings.js), rendered on Security >
  // Deception only (3.3.7); it owns the tuxwall-cban-auto cache and tells us
  // when the auto-ban state changes. This pane shows their state in one line
  // with a link to the switches.
  function renderCbanSettingsLine(d) {
    const el = document.getElementById("cban-settings-state");
    if (!el) return;
    if (!d || !d.auto_ban) {
      el.textContent = isAdminUser() ? "Community settings: unavailable right now." : "Community settings: administrators only.";
      return;
    }
    const r = d.reporting || {};
    el.textContent = `Automatic community bans: ${d.auto_ban.enabled
      ? "on (every medium-or-higher IP is banned locally for 90 days; the bulk-ban button is hidden)"
      : "off (ban IPs per row or with Ban all shown)"} · Reporting catches: ${r.enabled ? "on" : "off"}.`;
  }

  document.addEventListener("tw:community-settings", (e) => {
    const d = e.detail;
    renderCbanSettingsLine(d);
    if (!d || !d.auto_ban) return;
    const was = communityBans.auto && communityBans.auto.enabled;
    communityBans.auto = d.auto_ban;
    if (communityBans.data && was !== d.auto_ban.enabled) renderCommunityBans();
    else if (els.cbanBanAll) els.cbanBanAll.hidden = !!d.auto_ban.enabled;
  });

  function cbanFilteredRows() {
    const d = communityBans.data;
    if (!d || !d.ok) return [];
    const rank = CBAN_SEV_RANK[communityBans.filter] || 0;
    return (d.bans || []).filter((b) => (CBAN_SEV_RANK[b.severity] || 0) >= rank);
  }

  function cbanSevBadge(sev) {
    const s = ["critical", "high", "medium", "low"].includes(sev) ? sev : "low";
    return `<span class="cban-sev cban-sev-${s}">${esc((sev || "?").toUpperCase())}</span>`;
  }

  function renderCommunityBans() {
    const d = communityBans.data;
    if (!d || !d.ok) return;
    const rows = cbanFilteredRows();
    const shown = rows.slice(0, communityBans.shown);
    const auto = communityBans.auto || {};
    // Automatic mode owns enforcement: hide the manual bulk button (every
    // listed IP is already covered by the background sync) and show its
    // stats instead.
    if (els.cbanBanAll) els.cbanBanAll.hidden = !!auto.enabled;
    // Contributor count: the collector aggregates distinct installs over the
    // whole published list, so we surface it next to the IP count. A list fed
    // by a single install has no independent corroboration - say so plainly
    // instead of implying a crowd.
    const totalIps = d.bans ? d.bans.length : 0;
    const reporters = Number(d.reporters);
    const reportersKnown = Number.isFinite(reporters) && reporters > 0;
    const ipPart = rows.length === totalIps
      ? `${formatNumber(totalIps)} IPs`
      : `${formatNumber(rows.length)} of ${formatNumber(totalIps)} IPs`;
    els.cbanGenerated.textContent = ipPart +
      (reportersKnown
        ? ` · ${formatNumber(reporters)} reporter${reporters === 1 ? "" : "s"}`
        : "") +
      (d.cached ? " · cached" : "");
    els.cbanGenerated.title = reportersKnown
      ? `Community list fed by ${reporters} install${reporters === 1 ? "" : "s"}`
      : "";
    if (els.cbanSub) {
      if (reportersKnown && reporters < 2) {
        els.cbanSub.textContent =
          "Deception-verified IPs · single-source list (1 install reporting)";
        els.cbanSub.dataset.single = "1";
      } else {
        els.cbanSub.textContent = reportersKnown
          ? `Deception-verified IPs · fed by ${formatNumber(reporters)} installs`
          : "Deception-verified IPs from the community list";
        delete els.cbanSub.dataset.single;
      }
    }
    els.cbanBanAll.textContent = `Ban all shown (${formatNumber(shown.length)}) (90d)`;
    els.cbanBody.innerHTML = shown.map((b) => `
      <tr>
        <td class="mono">${esc(b.ip)}</td>
        <td>${cbanSevBadge(b.severity)}</td>
        <td class="mono">${esc(formatNumber(b.hits))}</td>
        <td class="mono">${esc(formatNumber(b.reporters))}</td>
        <td>${esc([b.city, b.country].filter(Boolean).join(", ") || "—")}</td>
        <td>${esc(b.isp || "—")}${b.asn ? ` <span class="muted">AS${esc(b.asn)}</span>` : ""}</td>
        <td class="mono muted">${esc(formatRelative(b.last_seen))}</td>
        <td style="text-align:right">
          ${actBtn("ban", "Ban via CrowdSec", `data-ip="${esc(b.ip)}"`, "cban-ban act-danger")}
        </td>
      </tr>`).join("") || '<tr><td colspan="8" class="empty">No community bans match this filter</td></tr>';
    if (rows.length > communityBans.shown) {
      els.cbanBody.insertAdjacentHTML("beforeend", `
        <tr class="cban-more-row">
          <td colspan="8" style="text-align:center;padding:10px">
            <button class="btn" type="button" id="cban-more">Load ${Math.min(CBAN_PAGE, rows.length - communityBans.shown)} more
              (${formatNumber(communityBans.shown)} of ${formatNumber(rows.length)} shown)</button>
          </td>
        </tr>`);
    }
  }

  async function refreshCommunityBans(force) {
    if (!force && communityBans.data && Date.now() - communityBans.loadedAt < 300000) {
      renderCommunityBans();
      return;
    }
    els.cbanStatus.textContent = "Loading…";
    try {
      const data = await fetchJSON("/api/crowdsec/community-bans");
      if (!data.ok) throw new Error(data.error || "unavailable");
      communityBans.data = data;
      // The cached community-bans response can omit `auto`; prefer the
      // shared settings module's state, then the server's, then the cache.
      const shared = window.twCommunitySettings && window.twCommunitySettings.data;
      communityBans.auto = (shared && shared.auto_ban) || data.auto || communityBans.auto
        || readCbanAutoCache() || { enabled: false };
      communityBans.loadedAt = Date.now();
      renderCommunityBans();
      els.cbanStatus.textContent = "";
    } catch (err) {
      els.cbanStatus.textContent = "Error: " + err.message;
    }
  }

  function bindCommunityBans() {
    document.querySelectorAll("[data-tw-community-settings]").forEach((a) => {
      a.addEventListener("click", (e) => {
        e.preventDefault();
        openSecurityPane("deception", "dec-community-card");
      });
    });
    // Guard: never let a missing element kill the boot chain.
    if (!els.cbanBody || !els.cbanBanAll) return;
    document.querySelectorAll("[data-cban-sev]").forEach((btn) => {
      btn.addEventListener("click", () => {
        communityBans.filter = btn.dataset.cbanSev;
        communityBans.shown = CBAN_PAGE; // new filter: back to the first page
        document.querySelectorAll("[data-cban-sev]").forEach((b) =>
          b.classList.toggle("btn-primary", b === btn));
        renderCommunityBans();
      });
    });

    els.cbanBody.addEventListener("click", (e) => {
      const more = e.target.closest("#cban-more");
      if (more) {
        communityBans.shown += CBAN_PAGE;
        renderCommunityBans();
        return;
      }
      const btn = e.target.closest(".cban-ban");
      if (!btn) return;
      openCsBanModal(btn.dataset.ip);
    });

    els.cbanBanAll.addEventListener("click", async () => {
      const d = communityBans.data;
      if (!d || !d.ok) return;
      // Bans what is actually displayed (respecting filter + paging), so
      // the button label "Ban all shown (N)" is always truthful.
      const ips = cbanFilteredRows()
        .slice(0, communityBans.shown)
        .map((b) => b.ip);
      if (!ips.length) return;
      if (!(await window.twConfirm(`Ban all ${ips.length} shown community IPs for 90 days? (local bans - nothing is reported to tuxwall.org)`))) return;
      els.cbanBanAll.disabled = true;
      let ok = 0;
      let failed = 0;
      for (const ip of ips) {
        try {
          const data = await postJSON("/api/crowdsec/ban", { ip, duration: "90d" });
          if (!data.ok) throw new Error(data.error || "ban failed");
          ok++;
          els.cbanStatus.textContent = `Banned ${ok}/${ips.length} (${ip}).`;
        } catch (err) {
          failed++;
        }
      }
      els.cbanBanAll.disabled = false;
      els.cbanStatus.textContent = `Banned ${ok} of ${ips.length} community IPs (90d, local only)${failed ? ` - ${failed} failed` : ""}.`;
      refreshCustomBlocklist();
      refreshCrowdsec();
    });
  }

  function setCsTab(pane) {
    document.querySelectorAll("#cs-subtabs .fw-subtab").forEach((b) =>
      b.classList.toggle("active", b.dataset.csPane === pane));
    document.querySelectorAll("#view-crowdsec .fw-pane[data-cs-pane]").forEach((p) => {
      p.hidden = p.dataset.csPane !== pane;
    });
    // Lazy loads: the community tab pulls (cached) on first open; the
    // banlist tab refetches so timed bans/expiry are fresh.
    if (pane === "community") {
      refreshCommunityBans();
      if (window.twCommunitySettings) {
        window.twCommunitySettings.refresh(10000).then((d) => renderCbanSettingsLine(d || window.twCommunitySettings.data));
      }
    }
    if (pane === "blocklist") refreshCustomBlocklist();
  }
  document.querySelectorAll("#cs-subtabs .fw-subtab").forEach((btn) => {
    btn.addEventListener("click", () => setCsTab(btn.dataset.csPane));
  });

  function bindCustomBlocklist() {
    els.cblAdd.addEventListener("click", async () => {
      const value = els.cblInput.value.trim();
      if (!value) return;
      els.cblAdd.disabled = true;
      els.cblStatus.textContent = "Adding…";
      try {
        const data = await postJSON("/api/crowdsec/blocklist/add", { entry: value });
        els.cblInput.value = "";
        els.cblStatus.textContent = data.warning
          ? data.message + " (" + data.warning + ")"
          : (data.message || "Added.");
        await refreshCustomBlocklist();
      } catch (err) {
        els.cblStatus.textContent = err.message;
      } finally {
        els.cblAdd.disabled = false;
      }
    });

    els.cblInput.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.cblAdd.click();
    });

    els.cblBody.addEventListener("click", async (e) => {
      const btn = e.target.closest(".cbl-remove");
      if (!btn) return;
      const entry = btn.dataset.entry;
      if (!(await window.twConfirm(`Remove ${entry} from the blocklist and lift its ban?`))) return;
      btn.disabled = true;
      els.cblStatus.textContent = "Removing…";
      try {
        const data = await postJSON("/api/crowdsec/blocklist/remove", { entry });
        els.cblStatus.textContent = data.warning
          ? data.message + " (" + data.warning + ")"
          : (data.message || "Removed.");
        await refreshCustomBlocklist();
      } catch (err) {
        els.cblStatus.textContent = err.message;
        btn.disabled = false;
      }
    });
  }

  let blPollTimer = null;

  function blocklistStatusLabel(status) {
    switch (status) {
      case "idle": return "Ready";
      case "updating": return "Updating…";
      case "ok": return "OK";
      case "error": return "Error";
      default: return String(status || "—").toUpperCase();
    }
  }

  function blocklistStatusBadge(s) {
    if (s.last_status === "ok") return '<span class="badge badge-ok">OK</span>';
    if (s.last_status === "error") {
      return `<span class="badge badge-err" title="${esc(s.last_error || "")}">Error</span>`;
    }
    return '<span class="badge">Never</span>';
  }

  function renderBlocklists(d) {
    if (!d.ok) {
      showBanner(true, d.error || "Blocklist data unavailable");
      return;
    }
    const st = d.state || {};
    const sources = d.sources || [];
    const enabledCount = sources.filter((s) => s.enabled).length;

    els.blDomains.textContent = formatNumber(st.total_domains || 0);
    els.blSources.textContent = `${enabledCount} / ${sources.length}`;
    els.blStatus.textContent = blocklistStatusLabel(st.status);
    els.blStatus.title = st.last_error || "";
    // tile colour = meaning: green working, amber updating / stale, red failed
    const stale = st.last_update && Date.now() / 1000 - st.last_update > 3 * 86400;
    blTileTone("bl-status-card", st.status === "error" ? "red" : st.status === "updating" ? "amber" : (st.status === "ok" || st.status === "idle") && st.last_update ? "green" : "neutral");
    blTileTone("bl-updated-card", !st.last_update ? "amber" : stale ? "amber" : "neutral");
    els.blUpdated.textContent = st.last_update ? formatRelative(st.last_update) : "Never";
    els.blUpdated.title = st.last_update ? formatDateTime(st.last_update) + (stale ? " — more than 3 days ago; the daily update may not be running" : "") : "";

    blTileTone("bl-domains-card", "neutral");
    blTileTone("bl-sources-card", "neutral");
    blTileTone("bl-queries-card", "neutral");
    blTileTone("bl-blocked-card", "red");
    bla.stats = d.stats || {};
    blaTiles();

    // each source: its domain count as a bar (share of the largest list) and,
    // with exactly one list enabled, the blocks it caused in the page's range
    const maxDom = Math.max(1, ...sources.map((s) => (s.last_status === "ok" ? s.domains || 0 : 0)));
    bla.sources = sources;
    els.blEmpty.hidden = sources.length > 0;
    els.blBody.innerHTML = sources.map((s) => {
      const n = s.last_status === "ok" ? s.domains || 0 : 0;
      const pct = Math.max(1.5, (n / maxDom) * 100);
      return `
      <tr>
        <td>
          <label class="toggle" title="Enable/disable this source">
            <input type="checkbox" class="bl-toggle" data-url="${esc(s.url)}" ${s.enabled ? "checked" : ""}>
            <span class="toggle-track"></span>
          </label>
        </td>
        <td class="mono bl-url">${esc(s.url)}</td>
        <td class="bl-dom-col">${s.last_status === "ok"
          ? `<span class="bl-dom${s.enabled ? "" : " bl-dom-off"}"><b>${formatNumber(n)}</b><span class="bl-dom-bar" aria-hidden="true"><i style="width:${pct.toFixed(1)}%"></i></span></span>`
          : "—"}</td>
        <td class="bl-hits-col" data-bl-hits="${esc(s.url)}">${blaSourceHits(s)}</td>
        <td class="muted">${s.last_updated ? formatRelative(s.last_updated) : "—"}</td>
        <td>${blocklistStatusBadge(s)}</td>
        <td>
          ${actBtn("delete", "Remove blocklist", `data-url="${esc(s.url)}"`, "bl-remove")}
        </td>
      </tr>`;
    }).join("");

    const whitelist = d.whitelist || [];
    els.wlEmpty.hidden = whitelist.length > 0;
    els.wlBody.innerHTML = whitelist.map((d) => `
      <tr>
        <td class="mono">${esc(d)}</td>
        <td>
          ${actBtn("delete", "Remove from whitelist", `data-domain="${esc(d)}"`, "wl-remove")}
        </td>
      </tr>`).join("");

    els.blLog.textContent = (st.log || []).join("\n") || "(no update has run yet)";
    els.blLog.scrollTop = els.blLog.scrollHeight;
    blHistRender(d.history, st);

    els.blUpdate.disabled = st.status === "updating";
    els.blHint.textContent = st.status === "updating" ? "Downloading lists and reloading Unbound…" : "";
  }

  async function postJSON(url, body) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
      cache: "no-store",
    });
    if (res.status === 401 && url !== "/api/auth/login") handleSessionExpired();
    const data = await res.json();
    if (!data.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function refreshBlocklists() {
    blaRefresh(false);
    blaTrendRefresh();
    try {
      const data = await fetchJSON("/api/blocklists");
      renderBlocklists(data);
      const status = (data.state || {}).status;
      if (status === "updating") {
        if (!blPollTimer) blPollTimer = setInterval(refreshBlocklists, 3000);
      } else if (blPollTimer) {
        clearInterval(blPollTimer);
        blPollTimer = null;
      }
    } catch (err) {
      showBanner(true, "Blocklist error: " + err.message);
    }
    try {
      renderRpz(await fetchJSON("/api/rpz"));
    } catch (err) {
      // RPZ section is optional; only surface a real API failure
      if (!err.message || !err.message.includes("HTTP 404")) {
        showBanner(true, "RPZ error: " + err.message);
      }
    }
  }

  function setBlTab(pane) {
    document.querySelectorAll("#bl-subtabs .fw-subtab").forEach((b) =>
      b.classList.toggle("active", b.dataset.blPane === pane));
    document.querySelectorAll("#view-blocklists .fw-pane[data-bl-pane]").forEach((p) => {
      p.hidden = p.dataset.blPane !== pane;
    });
  }
  document.querySelectorAll("#bl-subtabs .fw-subtab").forEach((btn) => {
    btn.addEventListener("click", () => setBlTab(btn.dataset.blPane));
  });

  // ── Blocklists > Activity (3.6.x) ─────────────────────────────────────────
  // What the lists actually do, from GET /api/blocklists/activity?range=1h|24h|7d
  // (dns_activity.py: unbound's block log lines + its query counter):
  // blocked (red) vs answered (green) queries stacked over time, the most
  // blocked domains (each with Allow -> the Whitelist form, pre-filled, never
  // sent), the devices blocked most, and per-source blocks on the Sources tab.
  // One range control (#bl-range) drives every chart and the two query tiles.
  // Clicking a bar narrows both lists to that bar's time window.
  const BLA_RANGES = {
    "1h": { sub: "Last hour · 5 min buckets", word: "in the last hour", short: "1 h", ttl: 30000 },
    "24h": { sub: "Last 24 hours · 15 min buckets", word: "in the last 24 hours", short: "24 h", ttl: 60000 },
    "7d": { sub: "Last 7 days · hourly buckets", word: "in the last 7 days", short: "7 d", ttl: 120000 },
  };
  const bla = {
    range: BLA_RANGES[localStorage.getItem("tw.bl.range")] ? localStorage.getItem("tw.bl.range") : "24h",
    cache: {}, data: null, chart: null, focus: null, busy: false, missing: false, error: "",
    hidden: new Set(), stats: null, sources: [], legendKey: "",
  };
  const blaKey = () => bla.range + (bla.focus ? "@" + bla.focus[0] + "-" + bla.focus[1] : "");

  // ── Shared stat-tile trend (3.6.x): a small sparkline and "vs yesterday"
  // inside any .stat-card, only where a history exists.
  //   twTileTrend(valueElOrId, { values: [..], now, prev, worse: "up"|"down"|null, unit, hint })
  //   values: oldest -> newest (e.g. 24 hourly totals); now / prev: today's and
  //   yesterday's figure for the delta (prev null/0 -> no delta). worse: which
  //   direction is bad (red); the other is green; null = neutral (muted).
  //   twTileTrend(el, null) removes it.
  function twTileTrend(el, o) {
    const v = typeof el === "string" ? document.getElementById(el) : el;
    const card = v && v.closest(".stat-card");
    if (!card) return;
    let box = card.querySelector(":scope > .stat-trend");
    if (!o || (o.values || []).length < 3 || !o.values.some((x) => x > 0)) { if (box) box.remove(); return; }
    if (!box) { box = document.createElement("div"); box.className = "stat-trend"; card.appendChild(box); }
    const p = TWChart.math.spark(o.values, 72, 18, 2);
    let delta = "";
    if (o.prev > 0 && o.now != null) {
      const ch = (o.now - o.prev) / o.prev * 100;
      const dir = Math.abs(ch) < 0.5 ? "flat" : ch > 0 ? "up" : "down";
      const tone = dir === "flat" || !o.worse ? "neutral" : dir === o.worse ? "bad" : "good";
      const txt = dir === "flat" ? "no change" : `${dir === "up" ? "▲" : "▼"} ${Math.abs(ch) >= 10 ? Math.round(Math.abs(ch)) : Math.abs(ch).toFixed(1)}%`;
      delta = `<span class="stat-delta stat-delta-${tone}" title="${esc(`Last 24 hours ${formatNumber(o.now)}${o.unit || ""}, the 24 hours before ${formatNumber(o.prev)}${o.unit || ""}`)}">${esc(txt)} <span>vs yesterday</span></span>`;
    }
    box.innerHTML = `<svg class="stat-spark" viewBox="0 0 72 18" aria-hidden="true"><path class="stat-spark-a" d="${p.area}"/><path class="stat-spark-l" d="${p.line}"/></svg>` + delta;
    box.title = o.hint || "";
  }

  // Sums of [t, value] rows over the last 24 h and the 24 h before; hourly spark of the last 24 h.
  function twDayTrend(rows, now) {
    const cut = now - 86400, cut2 = now - 2 * 86400;
    let cur = 0, prev = 0, prevKnown = false;
    const spark = [];
    rows.forEach(([t, v]) => {
      if (v == null) return;
      if (t >= cut) { cur += v; spark.push(v); } else if (t >= cut2) { prev += v; prevKnown = true; }
    });
    return { values: spark, now: cur, prev: prevKnown ? prev : null };
  }

  // Blocklists tiles: 7 d hourly activity (2 min cache), independent of the page range
  const blaTrend = { at: 0, data: null };
  async function blaTrendRefresh() {
    if (Date.now() - blaTrend.at < 120000 && blaTrend.data) return blaTrendPaint();
    blaTrend.at = Date.now();
    try {
      const d = await fetchJSON("/api/blocklists/activity?range=7d");
      if (d && d.ok) blaTrend.data = d;
    } catch (_) { blaTrend.data = null; }
    blaTrendPaint();
  }
  function blaTrendPaint() {
    const d = blaTrend.data;
    if (!d) { twTileTrend("bl-blocked", null); twTileTrend("bl-queries", null); return; }
    const pts = d.points || [];
    const b = twDayTrend(pts.map((p) => [p[0], p[1]]), d.now);
    if (!d.since || d.since > d.now - 2 * 86400 + 3600) b.prev = null;    // no full "yesterday" recorded yet
    twTileTrend("bl-blocked", Object.assign(b, { worse: null, hint: "Blocked per hour, last 24 hours" }));
    const qrows = pts.map((p) => [p[0], p[2] == null ? null : p[1] + p[2]]);
    const q = twDayTrend(qrows, d.now);
    // compare only when both days are fully counted
    const full = pts.filter((p) => p[0] >= d.now - 2 * 86400).every((p) => p[2] != null || !p[1]);
    if (!full || b.prev == null) q.prev = null;
    twTileTrend("bl-queries", Object.assign(q, { worse: null, hint: "Queries per hour, last 24 hours" }));
  }

  // Value text colour = meaning (the tile's own accent / top glow stays as designed)
  function blTileTone(id, tone) {
    const card = document.getElementById(id);
    if (card) card.dataset.tone = tone;
  }

  function blaInit() {
    const host = document.getElementById("bla-graph");
    if (!host || bla.chart || !window.TWChart) return !!bla.chart;
    bla.chart = TWChart.create(host, {
      kind: "stack", label: "DNS queries over time: blocked and answered", empty: "No DNS queries recorded in this range yet.",
      yFormat: TWChart.fmt.count, tip: blaTip, describe: (i) => blaTip(i, true),
      clickable: (i) => { const v = bla.view; return !!v && (v.values[i][0] + v.values[i][1]) > 0; },
      onClick: (i) => {
        const v = bla.view; if (!v) return;
        bla.focus = [v.t[i], v.t[i] + v.step];
        blaRefresh(true);
      },
    });
    host.twChart = bla.chart;
    const seg = document.getElementById("bl-range");
    seg.addEventListener("click", (e) => {
      const b = e.target.closest(".seg-btn[data-range]");
      if (b && b.dataset.range !== bla.range) blaSetRange(b.dataset.range);
    });
    seg.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const ids = Object.keys(BLA_RANGES);
      const i = (ids.indexOf(bla.range) + (e.key === "ArrowRight" ? 1 : ids.length - 1)) % ids.length;
      e.preventDefault();
      blaSetRange(ids[i]);
      seg.querySelector(`[data-range="${ids[i]}"]`).focus();
    });
    document.getElementById("bla-filter-clear").addEventListener("click", () => { bla.focus = null; blaRefresh(true); });
    document.getElementById("bla-domains").addEventListener("click", (e) => {
      const b = e.target.closest(".bla-allow");
      if (b) blaAllow(b.dataset.domain);
    });
    blaChrome();
    return true;
  }

  document.addEventListener("tw:role", () => { if (bla.data) blaRenderDomains(bla.data); });

  function blaSetRange(r) {
    bla.range = r;
    bla.focus = null;
    try { localStorage.setItem("tw.bl.range", r); } catch (_) { }
    blaChrome();
    const c = bla.cache[blaKey()];
    if (c) blaRender(c.data, true);
    blaRefresh(true);
  }

  function blaChrome() {
    const cfg = BLA_RANGES[bla.range];
    document.querySelectorAll("#bl-range .seg-btn").forEach((b) => {
      const on = b.dataset.range === bla.range;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
    });
    document.getElementById("bla-sub").textContent = cfg.sub;
    document.getElementById("bl-hits-head").textContent = `Blocks (${cfg.short})`;
    document.getElementById("rpzf-hits-head").textContent = `Blocks (${cfg.short})`;
  }

  async function blaRefresh(force) {
    if (!blaInit()) return;
    const key = blaKey(), cfg = BLA_RANGES[bla.range], c = bla.cache[key];
    if (!force && c && Date.now() - c.at < cfg.ttl) return;
    if (bla.busy && !force) return;
    if (bla.missing && !force && Date.now() - bla.missingAt < 600000) return;   // older API: ask again in 10 min
    bla.busy = true;
    let url = "/api/blocklists/activity?range=" + encodeURIComponent(bla.range);
    if (bla.focus) url += "&from=" + bla.focus[0] + "&to=" + bla.focus[1];
    try {
      const d = await fetchJSON(url);
      if (d && d.ok) {
        bla.cache[key] = { at: Date.now(), data: d };
        bla.missing = false; bla.error = "";
        if (blaKey() === key) blaRender(d, !c);
      }
    } catch (err) {
      bla.missing = /HTTP 404/.test(err.message || "");
      bla.missingAt = Date.now();
      bla.error = bla.missing ? "" : (err.message || "unavailable");
      if (!bla.data) blaRender(null, false);
    } finally { bla.busy = false; }
  }

  function blaPct(part, whole) {
    if (!whole) return "0";
    const p = (part / whole) * 100;
    return p >= 10 || p === 0 ? p.toFixed(0) : p.toFixed(1);
  }

  function blaRender(d, animate) {
    bla.data = d;
    const strip = document.getElementById("bla-strip");
    const domList = document.getElementById("bla-domains"), cliList = document.getElementById("bla-clients");
    const callout = document.getElementById("bla-callout");
    const cfg = BLA_RANGES[bla.range];
    blaTiles();
    blaSourcesHits();
    if (!d) {
      const msg = bla.missing
        ? "This router's TuxWall version does not record blocklist activity yet. Update TuxWall to see what your lists block."
        : bla.error ? `Could not load blocklist activity: ${bla.error}` : "Loading…";
      strip.innerHTML = `<span>${esc(msg)}</span>`;
      document.querySelector("#bla-chart-card .twc-wrap").hidden = true;
      domList.innerHTML = cliList.innerHTML = `<li class="bla-empty empty empty-sm">${esc(msg)}</li>`;
      callout.hidden = true;
      document.getElementById("bla-legend").innerHTML = "";
      return;
    }
    document.querySelector("#bla-chart-card .twc-wrap").hidden = false;
    // chart: blocked at the bottom (red), answered on top (green)
    const pts = d.points || [];
    const t = pts.map((p) => p[0]);
    const values = pts.map((p) => [p[1] || 0, p[2] == null ? 0 : p[2]]);
    const unknownQ = pts.filter((p) => p[2] == null && p[1] > 0).length;
    const keys = [
      { id: "blocked", label: "Blocked", color: "--red", hint: "Answered with \"does not exist\" because a blocklist or RPZ rule matched" },
      { id: "answered", label: "Answered", color: "--green", hint: "Resolved normally" },
    ];
    const view = { x0: t.length ? t[0] : d.now - d.span, x1: t.length ? t[t.length - 1] + d.step : d.now, step: d.step,
                   t, keys, values, spikes: [], unknown: pts.map((p) => p[2] == null) };
    bla.view = view;
    const totB = values.reduce((a, r) => a + r[0], 0), totA = values.reduce((a, r) => a + r[1], 0);
    const lkey = totB + "|" + totA + "|" + blaTotals(d).since;
    const lg = document.getElementById("bla-legend");
    if (lg && lkey !== bla.legendKey) {
      bla.legendKey = lkey;
      TWChart.legend(lg, keys.map((k, i) => ({
        id: k.id, label: k.label, color: k.color, on: !bla.hidden.has(k.id), title: k.hint,
        extra: `<b>${esc(TWChart.fmt.count(i ? totA : totB))}${i && blaTotals(d).since ? " since " + esc(TWChart.fmt.clock(blaTotals(d).since)) : i && !blaTotals(d).known ? " · counting" : ""}</b>`,
      })), (id, on) => {
        if (on) bla.hidden.delete(id); else bla.hidden.add(id);
        bla.chart.setHidden(id, !on);
      });
    }
    bla.chart.setData(view, { animate });
    const T = blaTotals(d);
    const total = totA + totB;
    const parts = [];
    if (T.known) {
      parts.push(`<span><b>${esc(formatNumber(T.kq))}</b> queries ${esc(T.full ? cfg.word : "since recording started")}</span>`);
      parts.push(`<span class="bla-strip-b"><b>${esc(formatNumber(T.full ? totB : T.kb))}</b> blocked (${blaPct(T.kb, T.kq)} %)</span>`);
      if (!T.full) parts.push(`<span><b>${esc(formatNumber(totB))}</b> blocked ${esc(cfg.word)}</span>`);
    } else if (totB) {
      parts.push(`<span class="bla-strip-b"><b>${esc(formatNumber(totB))}</b> blocked ${esc(cfg.word)}</span>`);
    }
    if (d.blocked_by_kind && d.blocked_by_kind.rpz) parts.push(`<span>of these <b>${esc(formatNumber(d.blocked_by_kind.rpz))}</b> by RPZ rules</span>`);
    if (unknownQ) parts.push(`<span class="twc-strip-note">Answered queries are counted from when the router started recording them; ` +
      `earlier bars show blocked queries only (they come from the resolver's log, which goes further back).</span>`);
    if (!total && !totB) parts.push(`<span>No DNS queries recorded ${esc(cfg.word)} yet. The chart fills in as devices use the network.</span>`);
    strip.innerHTML = parts.join("");

    // filter chip (a clicked bar)
    const fb = document.getElementById("bla-filter");
    fb.hidden = !d.filtered;
    if (d.filtered) {
      document.getElementById("bla-filter-text").textContent =
        `Showing ${TWChart.fmt.span(d.window[0], d.window[1] - d.window[0])} only`;
    }
    blaRenderDomains(d);
    blaRenderClients(d);
  }

  function blaTip(i, plain) {
    const v = bla.view;
    if (!v || i < 0 || i >= v.t.length) return "";
    const [b, a] = v.values[i];
    const when = TWChart.fmt.span(v.t[i], v.step);
    const unk = v.unknown[i];
    if (plain) return `${when}: ${formatNumber(b)} blocked` + (unk ? ", answered not recorded" : `, ${formatNumber(a)} answered (${blaPct(b, a + b)} % blocked)`);
    return `<div class="twc-tip-h">${esc(when)}</div>` +
      (unk ? "" : `<div class="twc-tip-total"><b>${esc(blaPct(b, a + b))} %</b> blocked</div>`) +
      `<div class="twc-tip-row"><i style="--c:var(--red)"></i><span>Blocked</span><b>${esc(formatNumber(b))}</b></div>` +
      `<div class="twc-tip-row"><i style="--c:var(--green)"></i><span>Answered</span><b>${unk ? "not recorded" : esc(formatNumber(a))}</b></div>` +
      (b ? '<div class="twc-tip-hint">Click to see what was blocked in this window</div>' : "");
  }

  function blaRenderDomains(d) {
    const list = document.getElementById("bla-domains");
    const doms = d.domains || [];
    const sub = document.getElementById("bla-dom-sub");
    sub.textContent = doms.length ? `${formatNumber(d.domains_total || doms.length)} different domains blocked` + (d.filtered ? " in this window" : "") : "What your devices tried to reach";
    if (!doms.length) {
      list.innerHTML = `<li class="bla-empty empty empty-sm">${esc(d.filtered ? "Nothing was blocked in this window." : "Nothing blocked " + BLA_RANGES[bla.range].word + ".")}</li>`;
      return;
    }
    const lead = doms[0].count || 1, admin = isAdminUser();
    list.innerHTML = doms.map((r, i) => {
      const rel = Math.max(1.5, (r.count / lead) * 100);
      const act = r.kind === "rpz"
        ? '<span class="badge bla-kind" title="Blocked by an RPZ rule; change it on the RPZ tab">RPZ</span>'
        : admin ? `<button type="button" class="btn btn-sm bla-allow" data-domain="${esc(r.domain)}" title="Open the Whitelist with ${esc(r.domain)} filled in">Allow</button>` : "";
      return `<li class="bla-row">
        <span class="bla-rank">${i + 1}</span>
        <span class="bla-name mono" title="${esc(r.domain)}">${esc(r.domain)}</span>
        <span class="bla-bar" aria-hidden="true"><i style="width:${rel.toFixed(1)}%"></i></span>
        <span class="bla-num"><b>${esc(formatNumber(r.count))}</b><span class="muted">${blaPct(r.count, d.blocked)} %</span></span>
        <span class="bla-act">${act}</span>
      </li>`;
    }).join("");
  }

  function blaRenderClients(d) {
    const list = document.getElementById("bla-clients");
    const callout = document.getElementById("bla-callout");
    const rows = d.clients || [];
    document.getElementById("bla-cli-sub").textContent = rows.length
      ? `${formatNumber(d.clients_total || rows.length)} address${(d.clients_total || rows.length) === 1 ? "" : "es"} had queries blocked` + (d.filtered ? " in this window" : "")
      : "Which devices asked for blocked domains";
    if (!rows.length) {
      list.innerHTML = `<li class="bla-empty empty empty-sm">${esc(d.filtered ? "No device was blocked in this window." : "No device was blocked " + BLA_RANGES[bla.range].word + ".")}</li>`;
      callout.hidden = true;
      return;
    }
    const lead = rows[0].count || 1;
    list.innerHTML = rows.map((r, i) => {
      const rel = Math.max(1.5, (r.count / lead) * 100);
      const label = r.name || r.addrs[0];
      const more = r.name ? r.addrs.join(", ") : r.addrs.slice(1).join(", ");
      return `<li class="bla-row bla-row-cli">
        <span class="bla-rank">${i + 1}</span>
        <span class="bla-name" title="${esc(r.addrs.join(", "))}"><span class="bla-dev">${esc(label)}</span>${more ? `<span class="bla-addr muted mono">${esc(more)}</span>` : ""}</span>
        <span class="bla-bar" aria-hidden="true"><i style="width:${rel.toFixed(1)}%"></i></span>
        <span class="bla-num"><b>${esc(formatNumber(r.count))}</b><span class="muted">${blaPct(r.count, d.blocked)} %</span></span>
        <span class="bla-act">${r.zone ? `<span class="badge bla-zone">${esc(r.zone)}</span>` : ""}</span>
      </li>`;
    }).join("");
    // one device behind most blocks: say so in plain words
    const top = rows[0], share = d.blocked ? top.count / d.blocked : 0;
    callout.hidden = !(share >= 0.5 && d.blocked >= 100);
    if (!callout.hidden) {
      callout.innerHTML = `<b>${esc(top.name || top.addrs[0])}</b> accounts for <b>${blaPct(top.count, d.blocked)} %</b> of all blocked queries. ` +
        "A device that keeps retrying a blocked tracker (smart TVs, phones, apps) can make the block rate look high. " +
        "That is usually harmless; if you don't recognise the device, look it up on the Clients page.";
    }
  }

  // Query totals and the block rate only over buckets where the query count
  // is known (blocked counts can reach further back than the query counter).
  function blaTotals(d) {
    const pts = (d && d.points) || [];
    const known = pts.filter((p) => p[2] != null);
    const kb = known.reduce((a, p) => a + (p[1] || 0), 0), ka = known.reduce((a, p) => a + p[2], 0);
    const full = known.length > 0 && pts.every((p) => p[2] != null || !p[1]);
    return { blocked: pts.reduce((a, p) => a + (p[1] || 0), 0), known: known.length, all: pts.length,
             kq: kb + ka, kb, full, since: known.length && !full ? known[0][0] : null };
  }

  function blaTiles() {
    const q = document.getElementById("bl-queries"), b = document.getElementById("bl-blocked");
    const ql = document.getElementById("bl-queries-label"), bl = document.getElementById("bl-blocked-label");
    const d = bla.data, cfg = BLA_RANGES[bla.range];
    if (d && !d.filtered) {
      const T = blaTotals(d);
      const sinceTxt = T.since ? `${TWChart.fmt.clock(T.since)}${Date.now() / 1000 - T.since > 86400 ? " " + TWChart.fmt.day(T.since) : ""}` : "";
      ql.textContent = T.since ? `Queries since ${sinceTxt}` : `Queries · ${cfg.short}`;
      bl.textContent = `Blocked · ${cfg.short}`;
      q.textContent = T.known ? formatNumber(T.kq) : d.queries_tracked === false ? "—" : "Counting";
      q.title = !T.known
        ? (d.queries_tracked === false ? "The resolver's query counter cannot be read right now" : "Query counting has just started; the first figure appears within a minute or two")
        : T.since ? `The router started counting queries at ${sinceTxt}; the full ${cfg.short} figure fills in by itself` : "";
      b.textContent = formatNumber(T.blocked) + (T.kq ? ` · ${blaPct(T.kb, T.kq)} %` : "");
      b.title = "Queries a blocklist or RPZ rule answered with \"does not exist\"" +
        (T.kq ? `; ${blaPct(T.kb, T.kq)} % of all queries` + (T.full ? "" : " in the part of the range with a query count") : "");
      return;
    }
    if (d && d.filtered) return;      // keep the range totals while a bar is selected
    const st = bla.stats || {};
    ql.textContent = "Total Queries";
    bl.textContent = "NXDOMAIN answers";
    q.textContent = st.queries != null ? formatNumber(st.queries) : "—";
    b.textContent = st.blocked != null ? formatNumber(st.blocked) : "—";
    b.title = "Every \"does not exist\" answer since the resolver last reloaded: blocked domains, but also names that simply don't exist";
  }

  // Sources tab: blocks per source in the page's range. Blocked names are
  // counted per merged zone, not per list, so a count is only attributable
  // while exactly one list is enabled.
  function blaSourceHits(s) {
    const d = bla.data;
    if (!s.enabled) return '<span class="muted">off</span>';
    if (!d || d.filtered) return "—";
    const enabled = (bla.sources || []).filter((x) => x.enabled).length;
    if (enabled !== 1) return '<span class="muted" title="Several lists overlap, so a block cannot be credited to one of them">shared</span>';
    return `<b class="bl-hits">${esc(formatNumber((d.blocked_by_kind || {}).blocklist || 0))}</b>`;
  }
  // RPZ Feeds tab: blocks per feed zone in the page's range (rpz_zones)
  function blaFeedHits(f) {
    const d = bla.data;
    if (!f.enabled) return '<span class="muted">off</span>';
    if (!d || d.filtered || !f.zone) return "—";
    const hit = (d.rpz_zones || []).find((z) => z[0] === f.zone);
    return hit ? `<b class="bl-hits">${esc(formatNumber(hit[1]))}</b>` : '<span class="muted">0</span>';
  }
  function blaSourcesHits() {
    (bla.rpzFeeds || []).forEach((f) => {
      const td = f.zone && document.querySelector(`#rpzf-body td[data-rpzf-zone="${CSS.escape(f.zone)}"]`);
      if (td) td.innerHTML = blaFeedHits(f);
    });
    (bla.sources || []).forEach((s) => {
      const td = document.querySelector(`#bl-body td[data-bl-hits="${CSS.escape(s.url)}"]`);
      if (td) td.innerHTML = blaSourceHits(s);
    });
  }

  // Allow: open the Whitelist tab with the domain filled in; the admin
  // still presses "Add to whitelist" (the existing flow), nothing is sent here.
  function blaAllow(domain) {
    setBlTab("whitelist");
    const input = els.wlDomain;
    input.value = domain;
    input.focus();
    input.select();
    const card = input.closest(".card");
    if (card) {
      card.classList.remove("bla-flash");
      void card.offsetWidth;
      card.classList.add("bla-flash");
    }
    let hint = document.getElementById("wl-prefill-hint");
    if (!hint) {
      hint = document.createElement("p");
      hint.id = "wl-prefill-hint";
      hint.className = "bl-note bl-note-sm";
      input.closest(".card-toolbar").after(hint);
    }
    hint.textContent = `Check the name, then press "Add to whitelist". ${domain} and its subdomains are allowed after the next blocklist update.`;
  }

  // Sources tab: update history as a timeline (time, domain change, ok / failed).
  // Older routers have no "history" yet: the last run is read from the state.
  function blHistRender(history, st) {
    const list = document.getElementById("bl-hist");
    if (!list) return;
    const f = TWChart.fmt;
    const when = (t) => `${f.day(t)} ${f.clock(t)}`;
    let rows = Array.isArray(history) ? history.slice(-12).reverse() : [];
    let note = "";
    if (!rows.length && st.last_update) {
      rows = [{ t: st.last_update, ok: st.status !== "error", domains: st.total_domains, error: st.last_error, sources: [] }];
      note = "Earlier updates were not recorded; the history fills in from the next update.";
    }
    if (!rows.length) {
      list.innerHTML = '<li class="bla-empty empty empty-sm">No update has run yet. Press Update Now on this tab, or wait for the daily update.</li>';
      return;
    }
    list.innerHTML = rows.map((r, i) => {
      const prev = r.before != null ? r.before : (rows[i + 1] && rows[i + 1].domains);
      const delta = r.ok && r.domains != null && prev != null ? r.domains - prev : null;
      const dtxt = delta == null ? "" : delta === 0 ? "no change" : (delta > 0 ? "+" : "−") + formatNumber(Math.abs(delta));
      const failed = (r.sources || []).filter((x) => !x.ok);
      const err = !r.ok ? (r.error || "failed") : failed.length ? `${failed.length} source${failed.length === 1 ? "" : "s"} failed: ${failed.map((x) => x.error || x.url).join("; ")}` : "";
      return `<li class="bl-hist-row ${r.ok ? (failed.length ? "bl-hist-warn" : "bl-hist-ok") : "bl-hist-fail"}">
        <span class="bl-hist-dot" aria-hidden="true"></span>
        <span class="bl-hist-when" title="${esc(formatDateTime(r.t))}">${esc(when(r.t))}<span class="muted"> · ${esc(formatRelative(r.t))}</span></span>
        <span class="bl-hist-state">${r.ok ? (failed.length ? "Partly" : "OK") : "Failed"}</span>
        <span class="bl-hist-dom">${r.domains != null ? `<b>${esc(formatNumber(r.domains))}</b> domains` : ""}${dtxt ? ` <span class="bl-hist-delta">${esc(dtxt)}</span>` : ""}</span>
        ${err ? `<span class="bl-hist-err" title="${esc(err)}">${esc(err)}</span>` : ""}
      </li>`;
    }).join("") + (note ? `<li class="bl-hist-note muted">${esc(note)}</li>` : "");
  }

  // ---- DNS page: Stats / Upstream subtabs + upstream resolver form ----
  function setDnsTab(pane) {
    document.querySelectorAll("#dns-subtabs .fw-subtab").forEach((b) =>
      b.classList.toggle("active", b.dataset.dnsPane === pane));
    document.querySelectorAll("#view-dns .fw-pane[data-dns-pane]").forEach((p) => {
      p.hidden = p.dataset.dnsPane !== pane;
    });
    if (pane === "ddns") loadDdns();
  }
  document.querySelectorAll("#dns-subtabs .fw-subtab").forEach((btn) => {
    btn.addEventListener("click", () => setDnsTab(btn.dataset.dnsPane));
  });

  const DNS_UPSTREAM_PRESETS = {
    recursive: [],
    adguard: ["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1", "2a10:50c0::ad2"],
    cleanbrowsing: ["185.228.168.168", "185.228.169.168", "2a0d:2a00:1::", "2a0d:2a00:2::"],
    cloudflare: ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"],
    comodo: ["8.26.56.26", "8.20.247.20"],
    controd: ["76.76.10.0", "76.76.2.0", "2606:1a40::", "2606:1a40:1::"],
    dnswatch: ["84.200.69.80", "84.200.70.40", "2001:1608:10:25::1c04:b12f", "2001:1608:10:25::9249:d69a"],
    google: ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
    mullvad: ["194.242.2.2", "2a07:a8c0::2"],
    opendns: ["208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53"],
    quad9: ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"],
  };

  // Providers with a published DoT hostname (verified reachable/cert-valid
  // from this router). Compose forwarders as IP@853#hostname when TLS is on.
  // Mullvad excluded: their public DNS service shut down on Nov 2, 2026.
  const DNS_UPSTREAM_DOT = {
    adguard: "dns.adguard-dns.com",
    cleanbrowsing: "family-filter-dns.cleanbrowsing.org",
    cloudflare: "cloudflare-dns.com",
    google: "dns.google",
    opendns: "dnsovertls.opendns.com",
    quad9: "dns.quad9.net",
  };

  function dnsUpCompose(choice, tls) {
    const ips = DNS_UPSTREAM_PRESETS[choice] || [];
    const host = tls ? DNS_UPSTREAM_DOT[choice] : null;
    if (!host) return ips;
    return ips.map((ip) => ip + "@853#" + host);
  }

  function dnsUpDetectChoice(fwd) {
    if (!fwd || !fwd.length) return "recursive";
    for (const name of Object.keys(DNS_UPSTREAM_PRESETS)) {
      for (const tls of [false, true]) {
        const ips = dnsUpCompose(name, tls);
        if (ips.length && ips.length === fwd.length && ips.every((ip) => fwd.includes(ip)))
          return name;
      }
    }
    return "pihole";
  }

  function dnsUpSyncTlsBox(choice) {
    const box = document.getElementById("dns-up-tls");
    if (!box) return;
    const supported = !!DNS_UPSTREAM_DOT[choice];
    box.disabled = !supported;
    if (!supported) box.checked = false;
  }
  document.querySelectorAll('input[name="dns-up-choice"]').forEach((r) => {
    r.addEventListener("change", () => dnsUpSyncTlsBox(r.value));
  });

  async function loadDnsUpstream() {
    const cur = document.getElementById("dns-up-current");
    const hint = document.getElementById("dns-up-hint");
    if (!cur) return;
    try {
      const d = await fetchJSON("/api/system/unbound-form");
      if (!d.ok) throw new Error(d.error || "load failed");
      const choice = dnsUpDetectChoice(d.forwarders || []);
      const radio = document.querySelector('input[name="dns-up-choice"][value="' + choice + '"]');
      if (radio) radio.checked = true;
      if (choice === "pihole" && (d.forwarders || []).length)
        document.getElementById("dns-up-pihole").value = d.forwarders[0];
      const tlsBox = document.getElementById("dns-up-tls");
      if (tlsBox) tlsBox.checked = !!d.tls_upstream;
      dnsUpSyncTlsBox(choice);
      cur.textContent = "Mode: " + (d.mode || "recursive") +
        (d.tls_upstream ? " (DNS-over-TLS)" : "") +
        ((d.forwarders || []).length ? " (" + d.forwarders.join(", ") + ")" : "");
      hint.textContent = "";
    } catch (err) {
      cur.textContent = "error";
      hint.textContent = err.message;
    }
  }

  const dnsUpSaveBtn = document.getElementById("dns-up-save");
  if (dnsUpSaveBtn) dnsUpSaveBtn.addEventListener("click", async () => {
    const hint = document.getElementById("dns-up-hint");
    const choice = (document.querySelector('input[name="dns-up-choice"]:checked') || {}).value || "recursive";
    const tlsBox = document.getElementById("dns-up-tls");
    const useTls = !!(tlsBox && tlsBox.checked && DNS_UPSTREAM_DOT[choice]);
    let forwarders = [];
    if (choice === "pihole") {
      const ip = document.getElementById("dns-up-pihole").value.trim();
      if (!ip) { hint.textContent = "Enter the Pi-hole / custom server address first."; return; }
      forwarders = [ip];
    } else {
      forwarders = dnsUpCompose(choice, useTls);
    }
    if (!(await window.twConfirm("Change upstream DNS (" + (useTls ? "DNS-over-TLS" : "plaintext port 53") + ") and hot-reload Unbound? A backup of router-dns.conf is made first; LAN DNS blips for a second."))) return;
    hint.textContent = "Saving…";
    dnsUpSaveBtn.disabled = true;
    try {
      // read the live form first so listen addresses/port/protocols are preserved
      const cur = await fetchJSON("/api/system/unbound-form");
      if (!cur.ok) throw new Error(cur.error || "load failed");
      await postJSON("/api/system/unbound-form", {
        interfaces: (cur.interfaces || []).join("\n"),
        port: String(cur.port != null ? cur.port : 53),
        do_ip4: !!cur.do_ip4,
        do_ip6: !!cur.do_ip6,
        forwarders: forwarders.join("\n"),
      });
      hint.textContent = "Saved — Unbound reloaded.";
      await loadDnsUpstream();
    } catch (err) {
      hint.textContent = err.message;
    } finally {
      dnsUpSaveBtn.disabled = false;
    }
  });

  // ---- DNS page: Dynamic DNS (3.5.3, admins; /api/ddns never returns a token) ----
  const ddnsEls = {
    body: document.getElementById("ddns-body"),
    empty: document.getElementById("ddns-empty"),
    detected: document.getElementById("ddns-detected"),
    hint: document.getElementById("ddns-hint"),
    modal: document.getElementById("ddns-modal"),
    title: document.getElementById("ddns-modal-title"),
    msg: document.getElementById("ddns-msg"),
    note: document.getElementById("ddns-form-note"),
    provider: document.getElementById("ddns-provider"),
  };
  let ddnsEntries = [];
  let ddnsEditId = "";
  const DDNS_NOTES = {
    cloudflare: "An API token with Zone → Read and DNS → Edit for this zone. A missing record is created; Proxied stays off unless switched on here.",
    duckdns: "The token from your duckdns.org account. With IPv4 off, DuckDNS fills the A record from the address the request comes from.",
    custom: "A GET URL with {ipv4} {ipv6} {ip} {hostname} placeholders ({ip} with both families: one request each). Basic auth only over https://.",
  };
  const DDNS_SOURCES = { wan: "WAN", lan: "LAN", external: "address check" };

  function ddnsStatusBadge(e) {
    const t = esc(e.message || "");
    switch (e.status) {
      case "ok": return `<span class="badge badge-ok" title="${t}">OK</span>`;
      case "error": return `<span class="badge badge-err" title="${t}">Error</span>`;
      case "disabled": return `<span class="badge badge-static" title="${t}">Disabled</span>`;
      case "no_address": return `<span class="badge" title="${t}">No address</span>`;
      default: return `<span class="badge" title="${t}">Pending</span>`;
    }
  }

  function renderDdns(d) {
    ddnsEntries = d.entries || [];
    const det = d.detected || {};
    const parts = [];
    if (det.v4) parts.push(`IPv4 ${det.v4} (${DDNS_SOURCES[det.v4_source] || "?"})`);
    if (det.v6) parts.push(`IPv6 ${det.v6} (${DDNS_SOURCES[det.v6_source] || "?"})`);
    ddnsEls.detected.textContent = parts.length ? "Public address: " + parts.join(" · ") : "";
    ddnsEls.empty.hidden = ddnsEntries.length > 0;
    ddnsEls.body.innerHTML = ddnsEntries.map((e) => {
      const ips = [e.ipv4 ? (e.last_ip4 || "—") : "", e.ipv6 ? (e.last_ip6 || "—") : ""].filter(Boolean);
      const upd = e.last_update
        ? `<span title="${esc(formatDateTime(e.last_update))}">${esc(formatRelative(e.last_update))}</span>` : "Never";
      return `<tr>
        <td>${esc(e.provider_label || e.provider)}</td>
        <td class="mono">${esc(e.hostname || "")}</td>
        <td class="mono">${ips.map(esc).join("<br>")}</td>
        <td class="muted">${upd}</td>
        <td>${ddnsStatusBadge(e)}</td>
        <td><div class="wg-actions">
          ${actBtn("updates", "Update now", `data-ddns-update="${esc(e.id)}"${e.enabled ? "" : " disabled"}`)}
          ${actBtn("edit", "Edit", `data-ddns-edit="${esc(e.id)}"`)}
          ${actBtn("delete", "Delete", `data-ddns-del="${esc(e.id)}"`)}
        </div></td>
      </tr>`;
    }).join("");
  }

  async function loadDdns(keepHint) {
    if (!ddnsEls.body || state.role !== "admin") return;
    try {
      renderDdns(await fetchJSON("/api/ddns"));
      if (!keepHint) ddnsEls.hint.textContent = "";
    } catch (err) {
      ddnsEls.hint.textContent = err.message;
    }
  }

  function ddnsSyncForm() {
    const p = ddnsEls.provider.value;
    ddnsEls.modal.querySelectorAll("[data-ddns-for]").forEach((el) => {
      el.hidden = !el.dataset.ddnsFor.split(" ").includes(p);
    });
    document.getElementById("ddns-host-label").textContent =
      p === "duckdns" ? "Subdomain" : p === "cloudflare" ? "Record name" : "Hostname";
    document.getElementById("ddns-hostname").placeholder =
      p === "duckdns" ? "myhome (.duckdns.org)" : p === "cloudflare" ? "home.example.com" : "home.example.net";
    ddnsEls.note.textContent = DDNS_NOTES[p] || "";
  }

  function ddnsOpen(e) {
    ddnsEditId = e ? e.id : "";
    const val = (id, v) => { document.getElementById(id).value = v || ""; };
    ddnsEls.provider.value = e ? e.provider : "cloudflare";
    val("ddns-zone", e && e.zone);
    val("ddns-hostname", e && e.hostname);
    val("ddns-token", "");
    val("ddns-url", "");
    val("ddns-user", e && e.username);
    val("ddns-pass", "");
    document.getElementById("ddns-token").placeholder = e && e.has_token ? `leave blank to keep ${e.token_hint}` : "";
    document.getElementById("ddns-url").placeholder = e && e.has_url
      ? `leave blank to keep ${e.url_hint}` : "https://dyn.example.net/update?host={hostname}&ip={ipv4}";
    document.getElementById("ddns-pass").placeholder = e && e.has_password ? "leave blank to keep" : "";
    document.getElementById("ddns-v4").checked = e ? !!e.ipv4 : true;
    document.getElementById("ddns-v6").checked = e ? !!e.ipv6 : false;
    document.getElementById("ddns-proxied").checked = !!(e && e.proxied);
    document.getElementById("ddns-enabled").checked = e ? !!e.enabled : true;
    ddnsEls.title.textContent = e ? "Edit Dynamic DNS entry" : "Add Dynamic DNS entry";
    ddnsEls.msg.textContent = "";
    ddnsSyncForm();
    ddnsEls.modal.hidden = false;
  }

  if (ddnsEls.body) {
    ddnsEls.provider.addEventListener("change", ddnsSyncForm);
    document.getElementById("ddns-add").addEventListener("click", () => ddnsOpen(null));
    ["ddns-modal-close", "ddns-cancel"].forEach((id) => document.getElementById(id).addEventListener("click", () => {
      ddnsEls.modal.hidden = true;
    }));
    document.getElementById("ddns-save").addEventListener("click", async (ev) => {
      const btn = ev.currentTarget;
      const get = (id) => document.getElementById(id).value.trim();
      const entry = {
        provider: ddnsEls.provider.value, zone: get("ddns-zone"), hostname: get("ddns-hostname"),
        token: get("ddns-token"), url: get("ddns-url"), username: get("ddns-user"),
        password: document.getElementById("ddns-pass").value,
        ipv4: document.getElementById("ddns-v4").checked, ipv6: document.getElementById("ddns-v6").checked,
        proxied: document.getElementById("ddns-proxied").checked,
        enabled: document.getElementById("ddns-enabled").checked,
      };
      if (ddnsEditId) entry.id = ddnsEditId;
      btn.disabled = true;
      ddnsEls.msg.textContent = "Saving…";
      try {
        await postJSON("/api/ddns/save", { entry });
        ddnsEls.modal.hidden = true;
        ddnsEls.hint.textContent = entry.enabled ? "Saved - the first update runs in a few seconds." : "Saved.";
        await loadDdns(true);
        if (entry.enabled) setTimeout(() => loadDdns(true), 6000);
      } catch (err) {
        ddnsEls.msg.textContent = err.message;
      } finally {
        btn.disabled = false;
      }
    });
    ddnsEls.body.addEventListener("click", async (ev) => {
      const b = ev.target.closest("button");
      if (!b) return;
      const id = b.dataset.ddnsUpdate || b.dataset.ddnsEdit || b.dataset.ddnsDel;
      const e = ddnsEntries.find((x) => x.id === id);
      if (!e) return;
      if (b.dataset.ddnsEdit) { ddnsOpen(e); return; }
      if (b.dataset.ddnsDel) {
        if (!(await window.twConfirm(`Delete the Dynamic DNS entry ${e.hostname}?\nThe DNS record itself stays as it is at ${e.provider_label}.`))) return;
        try {
          await postJSON("/api/ddns/delete", { id });
          ddnsEls.hint.textContent = "Deleted.";
        } catch (err) {
          ddnsEls.hint.textContent = err.message;
        }
        loadDdns(true);
        return;
      }
      b.disabled = true;
      ddnsEls.hint.textContent = "Updating " + e.hostname + "…";
      try {
        const r = await postJSON("/api/ddns/update", { id });
        const said = {
          updated: "Updated.", confirmed: "Already up to date at the provider.", error: "Update failed - see Status.",
          too_soon: "Just updated - try again in half a minute.", no_address: "No public address found - nothing sent.",
        };
        ddnsEls.hint.textContent = said[r.action] || "Done.";
      } catch (err) {
        ddnsEls.hint.textContent = err.message;
      }
      loadDdns(true);
    });
  }

  function bindBlocklistCatalog() {
    const modal = document.getElementById("bl-browse-modal");
    if (!modal) return;
    const body = document.getElementById("bl-browse-body");
    const search = document.getElementById("bl-browse-search");
    const hint = document.getElementById("bl-browse-hint");
    let mode = "sources";
    let items = [];
    let addedUrls = new Set();

    const closeModal = () => { modal.hidden = true; };

    function render() {
      const q = search.value.trim().toLowerCase();
      const rows = items.filter((i) =>
        !q || (i.name + " " + i.description + " " + i.url).toLowerCase().includes(q));
      body.innerHTML = rows.map((i) => {
        const added = addedUrls.has(i.url);
        return `<tr>
          <td>
            <b>${esc(i.name)}</b>${i.description ? ` <span class="muted">— ${esc(i.description)}</span>` : ""}<br>
            <span class="mono muted bl-browse-url">${esc(i.url)}</span>
          </td>
          <td>${added
            ? `<span class="muted">✓ added</span>`
            : `<button class="btn btn-sm btn-primary bl-browse-add" data-url="${esc(i.url)}" type="button">Add</button>`}</td>
        </tr>`;
      }).join("") || `<tr><td class="empty">No matches.</td></tr>`;
    }

    async function openBrowse(m) {
      mode = m;
      document.getElementById("bl-browse-title").textContent =
        m === "sources" ? "Browse blocklists" : "Browse RPZ feeds";
      hint.textContent = "Curated lists from tuxwall.org — entries already on this router show a checkmark.";
      search.value = "";
      items = [];
      render();
      modal.hidden = false;
      search.focus();
      try {
        // already-added sets from live table data
        addedUrls = new Set();
        try {
          const bl = await fetchJSON("/api/blocklists");
          (bl.sources || []).forEach((s) => addedUrls.add(s.url));
        } catch (err) { /* optional */ }
        if (mode === "rpz") {
          try {
            const rpz = await fetchJSON("/api/rpz");
            ((rpz && rpz.feeds) || []).forEach((f) => addedUrls.add(f.url));
          } catch (err) { /* optional */ }
        }
        const cat = await fetchJSON("/api/blocklists/catalog");
        items = (mode === "sources" ? cat.sources : cat.rpz) || [];
        if (!items.length) {
          const errs = (cat.errors || []).join("; ");
          hint.textContent = errs
            ? "Catalog unavailable from tuxwall.org: " + errs
            : "The catalog is empty — nothing published yet.";
        }
      } catch (err) {
        hint.textContent = "Catalog unavailable: " + err.message;
      }
      render();
    }

    body.addEventListener("click", async (e) => {
      const btn = e.target.closest(".bl-browse-add");
      if (!btn) return;
      btn.disabled = true;
      try {
        if (mode === "sources") {
          await postJSON("/api/blocklists/add", { url: btn.dataset.url });
        } else {
          const item = items.find((it) => it.url === btn.dataset.url);
          await postJSON("/api/rpz/feed/add", { url: btn.dataset.url, name: item ? item.name : "" });
        }
        addedUrls.add(btn.dataset.url);
        render();
        await refreshBlocklists();
      } catch (err) {
        showBanner(true, "Catalog add: " + err.message);
        btn.disabled = false;
      }
    });

    search.addEventListener("input", render);
    document.getElementById("bl-browse").addEventListener("click", () => openBrowse("sources"));
    document.getElementById("rpzf-browse").addEventListener("click", () => openBrowse("rpz"));
    document.getElementById("bl-browse-close").addEventListener("click", closeModal);
    modal.addEventListener("click", (e) => { if (e.target === modal) closeModal(); });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !modal.hidden) closeModal();
    });
  }

  function bindBlocklistActions() {
    els.blAdd.addEventListener("click", async () => {
      const url = els.blUrl.value.trim();
      if (!url) return;
      els.blAdd.disabled = true;
      try {
        await postJSON("/api/blocklists/add", { url });
        els.blUrl.value = "";
        await refreshBlocklists();
      } catch (err) {
        showBanner(true, "Add list: " + err.message);
      } finally {
        els.blAdd.disabled = false;
      }
    });

    els.blUrl.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.blAdd.click();
    });

    els.blUpdate.addEventListener("click", async () => {
      try {
        await postJSON("/api/blocklists/update", {});
      } catch (err) {
        showBanner(true, "Update: " + err.message);
      }
      await refreshBlocklists();
    });

    els.blBody.addEventListener("click", async (e) => {
      const btn = e.target.closest(".bl-remove");
      if (!btn) return;
      if (!(await window.twConfirm("Remove this blocklist source?"))) return;
      try {
        await postJSON("/api/blocklists/remove", { url: btn.dataset.url });
        await refreshBlocklists();
      } catch (err) {
        showBanner(true, "Remove: " + err.message);
      }
    });

    els.blBody.addEventListener("change", async (e) => {
      const toggle = e.target.closest(".bl-toggle");
      if (!toggle) return;
      try {
        await postJSON("/api/blocklists/toggle", { url: toggle.dataset.url });
      } catch (err) {
        showBanner(true, "Toggle: " + err.message);
      }
      await refreshBlocklists();
    });

    els.wlAdd.addEventListener("click", async () => {
      const domain = els.wlDomain.value.trim();
      if (!domain) return;
      els.wlAdd.disabled = true;
      try {
        await postJSON("/api/blocklists/whitelist/add", { domain });
        els.wlDomain.value = "";
        await refreshBlocklists();
      } catch (err) {
        showBanner(true, "Whitelist: " + err.message);
      } finally {
        els.wlAdd.disabled = false;
      }
    });

    els.wlDomain.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.wlAdd.click();
    });

    els.wlBody.addEventListener("click", async (e) => {
      const btn = e.target.closest(".wl-remove");
      if (!btn) return;
      if (!(await window.twConfirm(`Remove "${btn.dataset.domain}" from the whitelist?`))) return;
      try {
        await postJSON("/api/blocklists/whitelist/remove", { domain: btn.dataset.domain });
        await refreshBlocklists();
      } catch (err) {
        showBanner(true, "Whitelist remove: " + err.message);
      }
    });
  }

  const RPZ_ACTION_LABELS = {
    block: "Block (NXDOMAIN)",
    drop: "Drop (no answer)",
    redirect: "Redirect",
    passthru: "Passthru (exempt)",
  };

  function renderRpz(d) {
    if (!d.ok) {
      showBanner(true, d.error || "RPZ data unavailable");
      return;
    }
    const entries = d.entries || [];
    els.rpzEmpty.hidden = entries.length > 0;
    els.rpzBody.innerHTML = entries.map((e) => `
      <tr>
        <td class="mono">${e.match === "ip" ? `<span class="muted" title="Answer-IP policy">IP</span> ` : ""}${e.match === "ip" ? esc(e.domain) : "*." + esc(e.domain)}</td>
        <td>${RPZ_ACTION_LABELS[e.action] || esc(e.action)}</td>
        <td class="mono">${e.action === "redirect" ? esc(e.target) : "—"}</td>
        <td class="muted">${e.added_at ? formatRelative(e.added_at) : "—"}</td>
        <td>
          ${actBtn("delete", "Remove block", `data-domain="${esc(e.domain)}"`, "rpz-remove")}
        </td>
      </tr>`).join("");
    els.rpzHint.textContent = d.last_update ? `Zone last applied ${formatRelative(d.last_update)}` : "";

    const stats = d.stats || {};
    const statBits = [];
    if (stats["num.rpz.action.rpz-nxdomain"] != null) statBits.push(`blocked ${formatNumber(stats["num.rpz.action.rpz-nxdomain"])}`);
    if (stats["num.rpz.action.rpz-drop"] != null) statBits.push(`dropped ${formatNumber(stats["num.rpz.action.rpz-drop"])}`);
    if (stats["num.rpz.action.rpz-cname"] != null) statBits.push(`redirected ${formatNumber(stats["num.rpz.action.rpz-cname"])}`);
    if (stats["num.rpz.action.rpz-passthru"] != null) statBits.push(`passed ${formatNumber(stats["num.rpz.action.rpz-passthru"])}`);
    els.rpzaStats.textContent = statBits.length ? `Since restart: ${statBits.join(" · ")}` : "No RPZ hits yet";

    const hits = d.hits || [];
    els.rpzaEmpty.hidden = hits.length > 0;
    els.rpzaBody.innerHTML = hits.map((h) => `
      <tr>
        <td class="muted">${esc(h.time || "")}</td>
        <td class="mono">${esc(h.zone || "")}</td>
        <td class="mono">${esc(h.qname || "")}</td>
        <td>${esc((h.action || "").replace("rpz-", ""))}</td>
        <td class="mono">${esc(h.client || "")}</td>
      </tr>`).join("");

    const feeds = d.feeds || [];
    bla.rpzFeeds = feeds;
    els.rpzfEmpty.hidden = feeds.length > 0;
    els.rpzfBody.innerHTML = feeds.map((f) => `
      <tr>
        <td>
          <label class="toggle" title="Enable/disable this feed">
            <input type="checkbox" class="rpzf-toggle" data-url="${esc(f.url)}" ${f.enabled ? "checked" : ""}>
            <span class="toggle-track"></span>
          </label>
        </td>
        <td class="mono" title="${esc(f.name || "")}">${esc(f.name || f.url)}${f.name ? ` <span class="muted">(${esc(f.url)})</span>` : ""}</td>
        <td>${f.last_updated ? formatNumber(f.entries) : "—"}</td>
        <td class="bl-hits-col" data-rpzf-zone="${esc(f.zone || "")}">${blaFeedHits(f)}</td>
        <td class="muted">${f.last_updated ? formatRelative(f.last_updated) : "pending first download"}</td>
        <td>
          ${actBtn("delete", "Remove feed", `data-url="${esc(f.url)}"`, "rpzf-remove")}
        </td>
      </tr>`).join("");
  }

  function bindRpzActions() {
    const updateRpzPlaceholders = () => {
      const ipMode = els.rpzMatch.value === "ip";
      els.rpzDomain.placeholder = ipMode
        ? "IP range, e.g. 192.0.2.0/24 (blocks any answer resolving into it)"
        : "Domain, e.g. tracker.example.com (wildcard: covers subdomains too)";
    };

    els.rpzMatch.addEventListener("change", updateRpzPlaceholders);
    updateRpzPlaceholders();

    els.rpzAction.addEventListener("change", () => {
      els.rpzTarget.hidden = els.rpzAction.value !== "redirect";
    });

    els.rpzAdd.addEventListener("click", async () => {
      const domain = els.rpzDomain.value.trim();
      if (!domain) return;
      els.rpzAdd.disabled = true;
      try {
        await postJSON("/api/rpz/add", {
          domain,
          match: els.rpzMatch.value,
          action: els.rpzAction.value,
          target: els.rpzTarget.value.trim(),
        });
        els.rpzDomain.value = "";
        els.rpzTarget.value = "";
        await refreshBlocklists();
      } catch (err) {
        showBanner(true, "RPZ add: " + err.message);
      } finally {
        els.rpzAdd.disabled = false;
      }
    });

    els.rpzDomain.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.rpzAdd.click();
    });
    els.rpzTarget.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.rpzAdd.click();
    });

    els.rpzBulk.addEventListener("click", () => {
      els.rpzBulkRow.hidden = !els.rpzBulkRow.hidden;
    });

    els.rpzBulkGo.addEventListener("click", async () => {
      const text = els.rpzBulkText.value.trim();
      if (!text) return;
      els.rpzBulkGo.disabled = true;
      try {
        const res = await postJSON("/api/rpz/import", { text });
        if (res.errors && res.errors.length) {
          showBanner(true, "RPZ import (partial): " + res.errors.join("; "));
        } else {
          showBanner(false, "");
        }
        els.rpzBulkText.value = "";
        els.rpzBulkRow.hidden = true;
        await refreshBlocklists();
      } catch (err) {
        showBanner(true, "RPZ import: " + err.message);
      } finally {
        els.rpzBulkGo.disabled = false;
      }
    });

    els.rpzApply.addEventListener("click", async () => {
      try {
        await postJSON("/api/rpz/apply", {});
      } catch (err) {
        showBanner(true, "RPZ apply: " + err.message);
      }
      await refreshBlocklists();
    });

    els.rpzBody.addEventListener("click", async (e) => {
      const btn = e.target.closest(".rpz-remove");
      if (!btn) return;
      if (!(await window.twConfirm(`Remove the RPZ policy for "${btn.dataset.domain}"?`))) return;
      try {
        await postJSON("/api/rpz/remove", { domain: btn.dataset.domain });
        await refreshBlocklists();
      } catch (err) {
        showBanner(true, "RPZ remove: " + err.message);
      }
    });

    els.rpzfAdd.addEventListener("click", async () => {
      const url = els.rpzfUrl.value.trim();
      if (!url) return;
      els.rpzfAdd.disabled = true;
      try {
        await postJSON("/api/rpz/feed/add", { url, name: els.rpzfName.value.trim() });
        els.rpzfUrl.value = "";
        els.rpzfName.value = "";
        await refreshBlocklists();
      } catch (err) {
        showBanner(true, "RPZ feed add: " + err.message);
      } finally {
        els.rpzfAdd.disabled = false;
      }
    });

    els.rpzfUrl.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.rpzfAdd.click();
    });
    els.rpzfName.addEventListener("keydown", (e) => {
      if (e.key === "Enter") els.rpzfAdd.click();
    });

    els.rpzfRefresh.addEventListener("click", async () => {
      els.rpzfRefresh.disabled = true;
      try {
        await postJSON("/api/rpz/feed/refresh", {});
      } catch (err) {
        showBanner(true, "RPZ feed refresh: " + err.message);
      } finally {
        els.rpzfRefresh.disabled = false;
      }
      await refreshBlocklists();
    });

    els.rpzfBody.addEventListener("click", async (e) => {
      const btn = e.target.closest(".rpzf-remove");
      if (!btn) return;
      if (!(await window.twConfirm("Remove this RPZ feed? Its zone is removed from Unbound on the next reload."))) return;
      try {
        await postJSON("/api/rpz/feed/remove", { url: btn.dataset.url });
        await refreshBlocklists();
      } catch (err) {
        showBanner(true, "RPZ feed remove: " + err.message);
      }
    });

    els.rpzfBody.addEventListener("change", async (e) => {
      const toggle = e.target.closest(".rpzf-toggle");
      if (!toggle) return;
      try {
        await postJSON("/api/rpz/feed/toggle", { url: toggle.dataset.url });
      } catch (err) {
        showBanner(true, "RPZ feed toggle: " + err.message);
      }
      await refreshBlocklists();
    });
  }

  function pct(part, total) {
    if (!total) return "";
    return ` (${Math.round((part / total) * 100)}%)`;
  }

  // The router's own LAN address (from /api/system: Kea's router option and
  // the interface carrying it). Form examples and defaults follow it, so a
  // LAN other than 192.168.1.0/24 gets matching hints.
  function lanHintText(tpl) {
    const lanInfo = state.lanInfo;
    return String(tpl)
      .replace(/\{lan_ip\}/g, lanInfo.ip || "192.168.1.1")
      .replace(/\{lan_cidr\}/g, lanInfo.cidr || "192.168.1.0/24")
      .replace(/\{lan3\}/g, lanInfo.net3 || "192.168.1");
  }

  function applyLanHints(sys) {
    const lanInfo = state.lanInfo;
    const ip = String((sys && sys.dhcp && sys.dhcp.router) || "").split(",")[0].trim();
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(ip)) {
      let mask = 24;
      ((sys && sys.interfaces) || []).forEach((i) => (i.addrs || []).forEach((a) => {
        if (a.family === "inet" && a.addr === ip && a.mask) mask = Number(a.mask);
      }));
      const n = ip.split(".").reduce((acc, o) => acc * 256 + Number(o), 0);
      const net = mask > 0 ? n - (n % 2 ** (32 - mask)) : 0;
      lanInfo.ip = ip;
      lanInfo.net3 = ip.split(".").slice(0, 3).join(".");
      lanInfo.cidr = [24, 16, 8, 0].map((b) => Math.floor(net / 2 ** b) % 256).join(".") + "/" + mask;
    }
    document.querySelectorAll("[data-lan-placeholder]").forEach((el) => {
      el.placeholder = lanHintText(el.dataset.lanPlaceholder);
    });
    if (!lanInfo.ip) return;
    document.querySelectorAll("[data-lan-value]").forEach((el) => {
      if (el.dataset.lanFilled || el.value || document.activeElement === el) return;
      el.value = lanHintText(el.dataset.lanValue);
      el.dataset.lanFilled = "1";
    });
  }

  // Sidebar version badge, linked to this release's source (AGPL section 13).
  function setBrandVersion(el, ver) {
    el.textContent = "v" + ver;
    if (/^[0-9][0-9A-Za-z.~+-]*$/.test(ver)) el.href = "https://github.com/rezzonance/tuxwall/tree/v" + ver;
  }

  function renderSystem(d) {
    if (!d.ok) {
      showBanner(true, d.error || "System info unavailable");
      return;
    }
    applyLanHints(d);
    const brandVersion = document.getElementById("brand-version");
    if (brandVersion && d.tuxwall_version) setBrandVersion(brandVersion, d.tuxwall_version);
    const cpu = d.cpu || {};
    const mem = d.mem || {};
    const swap = d.swap || {};
    const disk = d.disk || {};

    els.sysHost.textContent = d.hostname || "—";
    state.sysHostname = d.hostname || "";
    if (!state.editingHost) {
      els.sysHost.textContent = state.sysHostname || "—";
    }
    els.sysCpu.textContent = cpu.cores ? `${cpu.cores} cores` + (cpu.temp != null ? ` · ${cpu.temp}°C` : "") : "—";
    els.sysMem.textContent = mem.total ? `${formatBytes(mem.used)} / ${formatBytes(mem.total)}${pct(mem.used, mem.total)}` : "—";
    els.sysUptime.textContent = formatUptime(d.uptime);
    els.sysLoad.textContent = (d.load || []).map((x) => x.toFixed(2)).join(" / ");
    els.sysDisk.textContent = disk.total ? `${formatBytes(disk.used)} / ${formatBytes(disk.total)}${pct(disk.used, disk.total)}` : "—";
    els.sysSwap.textContent = swap.total ? `${formatBytes(swap.used)} / ${formatBytes(swap.total)}` : "—";
    els.sysOs.textContent = d.os ? `${d.os}` : "—";
    if (els.sysRebootUptime) els.sysRebootUptime.textContent = d.uptime != null ? formatUptime(d.uptime) : "—";
    if (els.sysRebootBoot) els.sysRebootBoot.textContent = d.uptime != null
      ? new Date(Date.now() - d.uptime * 1000).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" })
      : "—";
    if (els.sysRebootChip) els.sysRebootChip.textContent = d.uptime != null ? `Up ${formatUptime(d.uptime)}` : "—";
    renderSysDetail(d);

    renderSysInterfaces(d);
  }

  // Interfaces arrive in kernel order with no indication of what each one is
  // for. The /api/system payload already tells us the WAN device and the DHCP
  // router address, so the role can be derived here without any API change.
  const SYS_IF_ROLES = [
    ["WAN", "wan"], ["LAN", "lan"], ["VPN", "vpn"], ["VLAN", "vlan"],
    ["BRIDGE", "bridge"], ["SHAPER", "shaper"], ["VIRT", "virt"],
  ];

  function sysIfaceRole(iface, d) {
    const name = iface.name || "";
    if (name && name === (d.wan || {}).ifname) return "WAN";
    if (/^wg\d/i.test(name)) return "VPN";
    if (/^ifb/i.test(name)) return "SHAPER";
    if (/[.@]\d+$/.test(name) || /^vlan/i.test(name)) return "VLAN";
    if (/^(br|bond)/i.test(name)) return "BRIDGE";
    const router = (d.dhcp || {}).router;
    if (router && (iface.addrs || []).some((a) => a.addr === router)) return "LAN";
    if (/^(docker|veth|virbr|tun|tap)/i.test(name)) return "VIRT";
    return "";
  }

  function renderSysInterfaces(d) {
    if (!els.sysInterfacesBody) return;
    const order = SYS_IF_ROLES.map((r) => r[0]);
    const list = (d.interfaces || []).map((i) => ({ i, role: sysIfaceRole(i, d) }));
    // WAN first, then LAN, then the rest - kernel order is meaningless here
    list.sort((a, b) => {
      const ra = order.indexOf(a.role), rb = order.indexOf(b.role);
      return (ra < 0 ? 99 : ra) - (rb < 0 ? 99 : rb)
          || String(a.i.name).localeCompare(String(b.i.name));
    });

    els.sysInterfacesBody.innerHTML = list.map(({ i, role }) => {
      // Point-to-point devices (wg0) and shaping devices (ifb*) report
      // operstate UNKNOWN while working normally - red would imply a fault,
      // so UNKNOWN gets its own neutral state rather than being lumped in
      // with DOWN the way the old badge did.
      const st = String(i.state || "").toUpperCase();
      const dot = st === "UP" ? "active" : st === "DOWN" ? "inactive" : "unknown";
      const stTitle = dot === "unknown"
        ? "The kernel reports no carrier state for this device type; this is normal for WireGuard and shaping interfaces."
        : "";
      const cls = (SYS_IF_ROLES.find((r) => r[0] === role) || [])[1] || "";
      const roleChip = role ? `<span class="if-role if-role-${cls}">${role}</span>` : "";

      const addrs = i.addrs || [];
      const MAX = 4;
      const shown = addrs.slice(0, MAX).map((a) => {
        const v6 = a.family === "inet6";
        return `<span class="if-ip"><i class="if-fam${v6 ? " v6" : ""}">${v6 ? "v6" : "v4"}</i>` +
               `<span class="mono">${esc(a.addr)}/${esc(a.mask)}</span></span>`;
      }).join("");
      const extra = addrs.length > MAX
        ? `<span class="if-more" title="${esc(addrs.slice(MAX).map((a) => a.addr + "/" + a.mask).join("\n"))}">+${addrs.length - MAX} more</span>`
        : "";

      return `<tr>
        <td><span class="if-name"><b class="mono">${esc(i.name)}</b>${roleChip}</span></td>
        <td><span class="if-state" title="${esc(stTitle)}"><span class="status-dot" data-status="${dot}"></span>` +
          `${esc(st || "UNKNOWN")}</span></td>
        <td class="mono if-mac">${esc(i.mac || "—")}</td>
        <td>${shown + extra || "<span class=\"muted\">—</span>"}</td>
      </tr>`;
    }).join("");
  }

  async function refreshFastfetch() {
    if (!els.sysFfInfo) return;
    try {
      const d = await fetchJSON("/api/system/fastfetch");
      if (!d.ok) {
        els.sysFfInfo.textContent = `Error: ${d.error || "fastfetch unavailable"}`;
      } else if (d.html_info || d.html) {
        els.sysFfInfo.innerHTML = d.html_info || d.html;
      } else {
        els.sysFfInfo.textContent = d.info || d.output;
      }
    } catch (err) {
      els.sysFfInfo.textContent = `Error: ${err.message}`;
    }
  }

  function renderSysDetail(d) {
    if (!els.sysDetail) return;
    if (!d || !d.ok) {
      els.sysDetail.innerHTML = `<p class="muted">Error: ${esc((d && d.error) || "system info unavailable")}</p>`;
      return;
    }
    const cpu = d.cpu || {};
    const mem = d.mem || {};
    const swap = d.swap || {};
    const disk = d.disk || {};
    const wan = d.wan || {};
    const dash = "\u2014";
    const val = (v) => (v === "" || v == null ? dash : esc(String(v)));
    const model = (cpu.model || "").replace(/\(R\)|\(TM\)/g, "").replace(/\s+CPU.*$/i, "").replace(/\s+/g, " ").trim();
    const upIfaces = (d.interfaces || []).filter((i) => i && i.state === "UP");
    const row = (k, v) => `<div class="sys-drow"><span>${k}</span><b>${v}</b></div>`;
    // Usage figures read as bare text; a bar makes "how full is it" scannable
    // at a glance and colours the warning levels.
    const meter = (k, v, used, total) => {
      const p = total ? Math.max(0, Math.min(100, (used / total) * 100)) : 0;
      const lvl = p >= 90 ? "crit" : p >= 75 ? "warn" : "";
      return `<div class="sys-drow sys-drow-meter"><span>${k}</span><b>${v}</b>` +
             `<div class="bar sys-dbar ${lvl}"><div class="bar-fill" style="width:${p.toFixed(1)}%"></div></div></div>`;
    };
    const grp = (title, rows, cls) => `<div class="sys-dgroup${cls ? " " + cls : ""}"><h4>${title}</h4>${rows}</div>`;
    const lanRows = upIfaces
      .filter((i) => i.name !== wan.ifname)
      .map((i) => {
        const v4 = (i.addrs || []).find((a) => a.family === "inet");
        return row("LAN " + esc(i.name), esc(v4 ? v4.addr + "/" + v4.mask : "no IPv4"));
      }).join("");
    els.sysDetail.innerHTML =
      grp("Platform",
        row("Hostname", val(d.hostname)) +
        row("OS", val(d.os)) +
        row("Kernel", val(d.kernel)) +
        row("Arch", val(d.arch)) +
        row("TuxWall", val(d.tuxwall_version ? "v" + d.tuxwall_version : "")) +
        row("Uptime", val(formatUptime(d.uptime))), "sys-dgroup-platform") +
      grp("Processor",
        row("Model", val(model)) +
        row("Cores", val(cpu.cores || "")) +
        row("Temp", val(cpu.temp != null ? cpu.temp + "\u00B0C" : "")) +
        row("Load", val((d.load || []).map((x) => Number(x).toFixed(2)).join(" / "))), "sys-dgroup-cpu") +
      grp("Memory",
        (mem.total
          ? meter("RAM", `${esc(formatBytes(mem.used))} / ${esc(formatBytes(mem.total))}`, mem.used, mem.total)
          : row("RAM", dash)) +
        (swap.total
          ? meter("Swap", `${esc(formatBytes(swap.used))} / ${esc(formatBytes(swap.total))}`, swap.used, swap.total)
          : row("Swap", "none")) +
        row("Available", val(mem.available != null ? formatBytes(mem.available) : "")), "sys-dgroup-mem") +
      grp("Storage",
        (disk.total
          ? meter("Used", `${esc(formatBytes(disk.used))} / ${esc(formatBytes(disk.total))}`, disk.used, disk.total)
          : row("Used", dash)) +
        row("Free", val(disk.avail != null ? formatBytes(disk.avail) : "")) +
        row("Device", val(disk.fs)) +
        row("Mount", val(disk.mount)), "sys-dgroup-storage") +
      grp("Network",
        row("WAN", val(wan.ifname ? `${wan.ifname}${wan.ipv4 ? " · " + wan.ipv4 : ""}` : "")) +
        row("Gateway", val(wan.gateway4)) +
        (lanRows || row("LAN", upIfaces.length ? `${upIfaces.length} up` : dash)), "sys-dgroup-net");
  }

  async function refreshSystem() {
    try {
      const data = await fetchJSON("/api/system");
      renderSystem(data);
    } catch (err) {
      showBanner(true, "System info error: " + err.message);
    }
  }

  // ── Bandwidth > Traffic Shaping (moved from System in 3.4.1; charts 3.5.0) ──
  // Status + limits: GET /api/sqm, read while the sub-tab is open (as before).
  // Charts: GET /api/sqm/history (every 10 s while Live is shown); the
  // bufferbloat test history + suggested limits: GET /api/sqm/tests. One panel
  // at a time (Is shaping working? / Queue health / Bufferbloat tests) keeps the
  // page as tall as it was.
  const SQM_RANGES = {
    live: { ttl: 9000, word: "10 min", step: 10 },
    "1h": { ttl: 20000, word: "1 h", step: 60 },
    "24h": { ttl: 60000, word: "24 h", step: 300 },
  };
  const SQM_TIN_COLORS = { Bulk: "--h-teal", "Best Effort": "--accent", Video: "--h-orange", Voice: "--h-purple" };
  const SQM_SPARE_COLORS = ["--h-teal", "--accent", "--h-purple", "--h-orange", "--h-pink", "--h-sky", "--green", "--amber"];
  const SQM_GRADE_GROUPS = [
    { id: "a", label: "A+ / A", color: "--green", grades: ["A+", "A"] },
    { id: "b", label: "B", color: "--h-teal", grades: ["B"] },
    { id: "c", label: "C", color: "--amber", grades: ["C"] },
    { id: "df", label: "D / F", color: "--red", grades: ["D", "F"] },
  ];
  const SQM_VIEWS = ["shaping", "queues", "tests"];
  const sqm = {
    view: SQM_VIEWS.includes(localStorage.getItem("tw.sqm.view")) ? localStorage.getItem("tw.sqm.view") : "shaping",
    range: SQM_RANGES[localStorage.getItem("tw.sqm.range")] ? localStorage.getItem("tw.sqm.range") : "live",
    dir: localStorage.getItem("tw.sqm.dir") === "up" ? "up" : "down",
    status: null, cache: {}, busy: {}, tests: null, testsAt: 0, testsBusy: false, charts: null, timer: 0,
    hidden: new Set(), v: {},
    mode: "line",          // speed test kind: "line" (shaping lifted, the default) | "shaped" (CAKE stays on)
    engine: "cloudflare",  // built-in (Cloudflare's speed test service) | "ookla" (only when its CLI is installed)
  };

  function sqmVisible() {
    const pane = document.querySelector('#view-bandwidth .fw-pane[data-bw-pane="shaping"]');
    return state.activeView === "bandwidth" && !!pane && !pane.hidden;
  }

  const sqmMs = (v) => (v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1).replace(/\.0$/, "") : String(+v.toFixed(2))) + " ms";
  const sqmWhen = (t) => TWChart.fmt.day(t) + " " + TWChart.fmt.clock(t);
  const sqmMbps = (v) => (v == null ? "—" : formatNumber(Math.round(v)) + " Mbps");
  function sqmGradeGroup(g) { return SQM_GRADE_GROUPS.find((x) => x.grades.includes(g)) || null; }
  function sqmGradeHTML(g, big) {
    if (!g) return '<span class="sqm-g sqm-g-none">—</span>';
    const grp = sqmGradeGroup(g);
    return `<span class="sqm-g${big ? " sqm-g-big" : ""}" style="--c:var(${grp ? grp.color : "--muted"})">${esc(g)}</span>`;
  }
  // a run with shaping on vs the line itself (shaping lifted)
  function sqmKindHTML(t) {
    return t && t.shaped
      ? '<span class="sqm-kind sqm-kind-shaped" title="Measured with shaping on (CAKE in place)">Shaped</span>'
      : '<span class="sqm-kind" title="Line speed: measured with shaping lifted">Line</span>';
  }

  // CAKE options in plain words, the tc spelling in the tooltip
  function sqmOptsHTML(cake) {
    const up = cake.up || null, dn = cake.down || null, o = up || dn;
    if (!o) return "";
    const items = [];
    const both = (k) => up && dn && up[k] === dn[k];
    const add = (label, title) => items.push(`<li class="sqm-opt" title="${esc(title)}">${label}</li>`);
    const ds = { diffserv3: "3 classes", diffserv4: "4 classes", diffserv8: "8 classes", besteffort: "one class", precedence: "8 classes" };
    if (o.diffserv) add(esc(ds[o.diffserv] || o.diffserv), `${o.diffserv}: traffic is sorted by its DSCP mark into ${o.diffserv === "diffserv3" ? "Bulk, Best Effort and Voice" : "classes"}; each class has its own share of the bandwidth${o.wash ? "" : " (nowash: the marks are left as they are)"}`);
    const fm = { "dual-srchost": "fair per device", "dual-dsthost": "fair per device", "triple-isolate": "fair per device", hosts: "fair per host", srchost: "fair per sender", dsthost: "fair per receiver", flows: "fair per connection", flowblind: "no flow fairness" };
    const fmodes = [up && up.flowmode, dn && dn.flowmode].filter(Boolean);
    if (fmodes.length) add(esc(fm[fmodes[0]] || fmodes[0]), `${[...new Set(fmodes)].join(" / ")}: bandwidth is shared fairly between LAN devices first, then between each device's connections`);
    if (both("nat") ? o.nat : (up || {}).nat) add("NAT-aware", "nat: CAKE looks up the real LAN device behind the router's address, so per-device fairness works through NAT");
    const ack = up ? up.ack_filter : "disabled";
    if (ack && ack !== "disabled") add(ack === "aggressive" ? "ACK filter ↑ (aggressive)" : "ACK filter ↑", `ack-filter${ack === "aggressive" ? "-aggressive" : ""}: drops redundant TCP acknowledgements on the upload so downloads don't stall on a busy uplink (these show up as ACK-filter drops — normal)`);
    if (o.overhead != null) add(`overhead <b>${esc(String(o.overhead))} B</b>`, `overhead ${o.overhead}${o.mpu ? " mpu " + o.mpu : ""}: bytes added per packet for the link's framing (18 = Ethernet), so the limit matches what the modem really sends`);
    if (o.rtt_us) add(`RTT <b>${esc(String(Math.round(o.rtt_us / 1000)))} ms</b>`, `rtt ${Math.round(o.rtt_us / 1000)}ms: how long a queue may grow before CAKE reacts (100 ms suits internet traffic)`);
    if (o.split_gso) add("split GSO", "split-gso: big offload super-packets are cut into normal packets so small packets (games, calls) don't wait behind them");
    if (o.atm && o.atm !== "noatm") add(esc(o.atm.toUpperCase()) + " framing", `${o.atm}: cell framing compensation for DSL lines`);
    return items.join("");
  }

  async function refreshSqm() {
    if (!els.sqmStatus) return;
    sqmInit();
    sqmLoop();
    try {
      const d = await fetchJSON("/api/sqm");
      if (!d.ok) throw new Error(d.error || "SQM unavailable");
      sqm.status = d;
      const st = d.active ? "on" : d.wan_shaped || d.ifb_shaped ? "partial" : "off";
      els.sqmStatus.innerHTML = `<span class="sqm-status-dot sqm-dot-${st}" aria-hidden="true"></span>${st === "on" ? "Active" : st === "partial" ? "Partial" : "Off"}`;
      els.sqmStatus.className = "sqm-status-" + st;
      els.sqmStatusNote.textContent = st === "on"
        ? `CAKE on ${d.wan} ↑ + ${d.ifb} ↓`
        : st === "partial" ? `CAKE only on ${d.wan_shaped ? d.wan : d.ifb} — run Apply to set up both sides`
          : "Shaping is off — run Apply to enable";
      els.sqmWan.textContent = d.wan || "—";
      els.sqmDown.textContent = d.down_mbit != null ? `${d.down_mbit} Mbps` : "—";
      els.sqmUp.textContent = d.up_mbit != null ? `${d.up_mbit} Mbps` : "—";
      els.sqmDrops.textContent = d.down_drops != null || d.up_drops != null
        ? `↓ ${d.down_drops != null ? formatNumber(d.down_drops) : "—"} · ↑ ${d.up_drops != null ? formatNumber(d.up_drops) : "—"}`
        : "—";
      if (document.activeElement !== els.sqmDownIn) els.sqmDownIn.value = d.down_mbit ?? "";
      if (document.activeElement !== els.sqmUpIn) els.sqmUpIn.value = d.up_mbit ?? "";
      // the built-in engine is always there; Ookla's CLI only when the admin installed it
      const engines = Array.isArray(d.engines) ? d.engines : ["cloudflare"];
      const engSeg = document.getElementById("sqm-engine");
      if (engSeg) engSeg.hidden = !engines.includes("ookla");
      const engHint = document.getElementById("sqm-engine-hint");
      if (engHint) engHint.hidden = engines.includes("ookla");
      if (!engines.includes(sqm.engine) || (sqm.engine === "ookla" && !(d.ookla && d.ookla.accepted))) { sqm.engine = "cloudflare"; sqmChrome(); }
      if (!state.sqmTestRunning) els.sqmTest.disabled = false;
      const shapedBtn = document.querySelector('#sqm-mode [data-mode="shaped"]');
      if (shapedBtn) {
        shapedBtn.disabled = st !== "on";
        shapedBtn.title = st === "on" ? shapedBtn.dataset.title || shapedBtn.title
          : "Bufferbloat with shaping on: needs shaping on both sides - apply limits first";
        if (st !== "on" && sqm.mode === "shaped") { sqm.mode = "line"; sqmChrome(); }
      }
    } catch (err) {
      els.sqmStatus.textContent = "Error";
      els.sqmStatusNote.textContent = err.message;
    }
    sqmFetch(sqm.range);
    sqmTestsFetch(false);
  }

  function sqmInit() {
    if (sqm.charts || !window.TWChart || !document.getElementById("sqm-graph")) return;
    const f = TWChart.fmt;
    const mk = (id, o) => { const host = document.getElementById(id); const c = TWChart.create(host, o); host.twChart = c; return c; };
    sqm.charts = {
      main: mk("sqm-graph", {
        kind: "mirror", yFormat: f.bitsShort, empty: "Collecting samples… (every 10 s)",
        label: "Is shaping working? WAN download above the axis, upload below, shaping limits dashed, latency on the right-hand axis",
        tip: (i) => sqmMainTip(i, false), describe: (i) => sqmMainTip(i, true),
      }),
      share: mk("sqm-q-share", {
        kind: "stack", yFormat: f.bitsShort, empty: "No CAKE statistics yet", label: "Traffic per CAKE class",
        tip: (i) => sqmShareTip(i, false), describe: (i) => sqmShareTip(i, true),
      }),
      delay: mk("sqm-q-delay", {
        kind: "area", yFormat: sqmMs, empty: "No CAKE statistics yet", label: "Queue delay per CAKE class, average and peak",
        tip: (i) => sqmDelayTip(i, false), describe: (i) => sqmDelayTip(i, true),
      }),
      drops: mk("sqm-q-drops", {
        kind: "stack", yFormat: f.count, empty: "No CAKE statistics yet", label: "Drops, ECN marks and ACK-filter drops per minute",
        tip: (i) => sqmDropsTip(i, false), describe: (i) => sqmDropsTip(i, true),
      }),
      tests: mk("sqm-t-graph", {
        kind: "stack", yFormat: sqmMs, xLabels: false, empty: "No tests yet", label: "Latency added under load, per bufferbloat test",
        tip: (i) => sqmTestTip(i, false), describe: (i) => sqmTestTip(i, true),
      }),
    };
    sqmSeg("sqm-view", "view", () => sqm.view, sqmSetView);
    sqmSeg("sqm-range", "range", () => sqm.range, (r) => {
      sqm.range = r;
      try { localStorage.setItem("tw.sqm.range", r); } catch (_) { }
      sqmChrome(); sqmFetch(r); sqmRender();
    });
    sqmSeg("sqm-dir", "dir", () => sqm.dir, (d) => {
      sqm.dir = d;
      try { localStorage.setItem("tw.sqm.dir", d); } catch (_) { }
      sqmChrome(); sqmRender();
    });
    const shapedBtn = document.querySelector('#sqm-mode [data-mode="shaped"]');
    if (shapedBtn) shapedBtn.dataset.title = shapedBtn.title;
    sqmSeg("sqm-mode", "mode", () => sqm.mode, (m) => { sqm.mode = m; sqmChrome(); });
    sqmSeg("sqm-engine", "engine", () => sqm.engine, async (x) => {
      // Ookla only after an admin accepted its licence + privacy terms (once per router)
      if (x === "ookla" && !(sqm.status && sqm.status.ookla && sqm.status.ookla.accepted) && !(await sqmOoklaAccept())) {
        sqmChrome();
        return;
      }
      sqm.engine = x; sqmChrome();
    });
    sqmChrome();
  }

  // The Ookla engine's dialog: links to Ookla's EULA + privacy policy and an
  // "I accept" checkbox (admins only) -> POST /api/sqm/ookla/accept. Resolves
  // true once the acceptance is recorded.
  function sqmOoklaAccept() {
    const modal = document.getElementById("sqm-ookla-modal");
    if (!modal) return Promise.resolve(false);
    const agree = document.getElementById("sqm-ookla-agree"), ok = document.getElementById("sqm-ookla-ok");
    const hint = document.getElementById("sqm-ookla-hint"), note = document.getElementById("sqm-ookla-note");
    const terms = (sqm.status && sqm.status.ookla) || {};
    if (terms.eula) document.getElementById("sqm-ookla-eula").href = terms.eula;
    if (terms.privacy) document.getElementById("sqm-ookla-privacy").href = terms.privacy;
    const admin = state.role === "admin";
    agree.checked = false;
    agree.disabled = !admin;
    ok.disabled = true;
    hint.textContent = "";
    note.textContent = admin ? "Recorded once for this router (who and when). Only an administrator can accept."
      : "Only an administrator can accept Ookla's terms - until then the built-in test is used.";
    return new Promise((resolve) => {
      let busy = false;
      const finish = (v) => {
        modal.removeEventListener("click", onClick);
        agree.removeEventListener("change", onChange);
        obs.disconnect();
        if (!modal.hidden) modal.hidden = true;
        resolve(v);
      };
      const onChange = () => { ok.disabled = !admin || !agree.checked || busy; };
      const onClick = async (e) => {
        if (e.target.closest("#sqm-ookla-cancel, #sqm-ookla-close")) { finish(false); return; }
        if (!e.target.closest("#sqm-ookla-ok") || ok.disabled) return;
        busy = true; ok.disabled = true; hint.textContent = "Saving…";
        try {
          const r = await postJSON("/api/sqm/ookla/accept", { accept: true });
          if (sqm.status) sqm.status.ookla = Object.assign({}, sqm.status.ookla || {}, { accepted: !!r.accepted, accepted_at: r.accepted_at });
          finish(!!r.accepted);
        } catch (err) {
          busy = false; hint.textContent = err.message; onChange();
        }
      };
      // Esc / backdrop close the dialog (enhance.js) -> a refusal
      const obs = new MutationObserver(() => { if (modal.hidden) finish(false); });
      modal.addEventListener("click", onClick);
      agree.addEventListener("change", onChange);
      modal.hidden = false;
      obs.observe(modal, { attributes: true, attributeFilter: ["hidden"] });
    });
  }

  function sqmSeg(id, attr, get, set) {
    const seg = document.getElementById(id);
    if (!seg) return;
    seg.addEventListener("click", (e) => {
      const b = e.target.closest(`.seg-btn[data-${attr}]`);
      if (b && !b.disabled && b.dataset[attr] !== get()) set(b.dataset[attr]);
    });
    seg.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const ids = [...seg.querySelectorAll(`.seg-btn[data-${attr}]`)].filter((b) => !b.disabled).map((b) => b.dataset[attr]);
      if (!ids.length) return;
      const i = (Math.max(0, ids.indexOf(get())) + (e.key === "ArrowRight" ? 1 : ids.length - 1)) % ids.length;
      e.preventDefault();
      set(ids[i]);
      seg.querySelector(`[data-${attr}="${ids[i]}"]`).focus();
    });
  }

  function sqmSetView(v) {
    sqm.view = v;
    try { localStorage.setItem("tw.sqm.view", v); } catch (_) { }
    sqmChrome();
    if (v === "tests") sqmTestsFetch(false); else sqmFetch(sqm.range);
    sqmRender();
  }

  function sqmChrome() {
    const seg = (id, attr, val) => document.querySelectorAll(`#${id} .seg-btn`).forEach((b) => {
      const on = b.dataset[attr] === val;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
    });
    seg("sqm-view", "view", sqm.view);
    seg("sqm-range", "range", sqm.range);
    seg("sqm-dir", "dir", sqm.dir);
    seg("sqm-mode", "mode", sqm.mode);
    seg("sqm-engine", "engine", sqm.engine);
    document.querySelectorAll("#sqm-card .sqm-panel").forEach((p) => { p.hidden = p.dataset.panel !== sqm.view; });
    const dir = document.getElementById("sqm-dir"), rng = document.getElementById("sqm-range");
    if (dir) dir.hidden = sqm.view !== "queues";
    if (rng) rng.hidden = sqm.view === "tests";
  }

  function sqmLoop() {
    if (sqm.timer) return;
    sqm.timer = setInterval(() => {
      if (!sqmVisible()) { clearInterval(sqm.timer); sqm.timer = 0; return; }
      if (!document.hidden && sqm.view !== "tests") sqmFetch(sqm.range);
    }, 10000);
  }

  async function sqmFetch(r) {
    const c = sqm.cache[r];
    if ((c && Date.now() - c.at < SQM_RANGES[r].ttl) || sqm.busy[r]) { if (c && sqm.range === r) sqmRender(); return; }
    sqm.busy[r] = true;
    try {
      const d = await fetchJSON("/api/sqm/history?range=" + encodeURIComponent(r));
      if (d && d.ok) {
        sqm.cache[r] = { at: Date.now(), data: d };
        if (sqm.range === r) sqmRender();
      }
    } catch (_) { /* keep the last chart */ }
    finally { sqm.busy[r] = false; }
  }

  async function sqmTestsFetch(force) {
    if (sqm.testsBusy || (!force && sqm.tests && Date.now() - sqm.testsAt < 60000)) { if (sqm.tests && sqm.view === "tests") sqmRender(); return; }
    sqm.testsBusy = true;
    try {
      const d = await fetchJSON("/api/sqm/tests");
      if (d && d.ok) { sqm.tests = d; sqm.testsAt = Date.now(); if (sqm.view === "tests") sqmRender(); }
    } catch (_) { /* keep the last list */ }
    finally { sqm.testsBusy = false; }
  }

  function sqmRender() {
    if (!sqm.charts || !sqmVisible()) return;
    const c = sqm.cache[sqm.range];
    const h = c ? c.data : null;
    const opts = document.getElementById("sqm-opts");
    if (opts && h) {
      const html = sqmOptsHTML(h.cake || {});
      if (opts.dataset.html !== html) { opts.innerHTML = html; opts.dataset.html = html; }
    }
    if (sqm.view === "shaping") sqmRenderMain(h);
    else if (sqm.view === "queues") sqmRenderQueues(h);
    else sqmRenderTests();
  }

  function sqmCols(h) {
    const p = (h && h.points) || [];
    return {
      t: p.map((x) => x[0]), dur: p.map((x) => x[1]), rx: p.map((x) => x[2]), tx: p.map((x) => x[3]),
      lat: p.map((x) => x[4]), latMax: p.map((x) => x[5]), jit: p.map((x) => x[6]), loss: p.map((x) => x[7]),
      down: p.map((x) => x[8]), up: p.map((x) => x[9]),
    };
  }

  function sqmEmpty(h) {
    return h && h.state === "off" ? "Shaping is off — no CAKE statistics (Apply limits to turn it on)" : "Collecting samples… (every 10 s)";
  }

  function sqmRenderMain(h) {
    const chart = sqm.charts.main, f = TWChart.fmt;
    chart.opts.empty = sqmEmpty(h);
    const sum = document.getElementById("sqm-sum"), latEl = document.getElementById("sqm-lat");
    if (!h) { chart.setData(null); return; }
    const s = sqmCols(h), lim = h.limits || {};
    const lines = [];
    if (lim.down) lines.push({ v: lim.down, side: "top", label: "limit " + f.bits(lim.down), color: "--red", dash: [6, 4] });
    if (lim.up) lines.push({ v: lim.up, side: "bottom", label: "limit " + f.bits(lim.up), color: "--red", dash: [6, 4] });
    const view = {
      x0: h.now - h.span, x1: h.now, lines,
      series: [{ id: "wan", label: "WAN", color: "--accent", colorBottom: "--amber", t: s.t, dur: s.dur, top: s.rx, bottom: s.tx }],
      overlay: { t: s.t, dur: s.dur, v: s.lat, color: "--h-purple", format: sqmMs },
    };
    sqm.v.main = { h, s };
    chart.setData(s.t.length ? view : null);
    // latency while the line is busy (>= half a limit) vs quiet: flat = shaping works
    const quiet = [], busy = [];
    let pkDn = 0, pkUp = 0;
    s.t.forEach((_, i) => {
      const dn = lim.down ? s.rx[i] / lim.down : 0, up = lim.up ? s.tx[i] / lim.up : 0;
      pkDn = Math.max(pkDn, dn); pkUp = Math.max(pkUp, up);
      if (s.lat[i] == null) return;
      (dn >= 0.5 || up >= 0.5 ? busy : dn < 0.1 && up < 0.1 ? quiet : []).push(s.lat[i]);
    });
    const last = s.lat.filter((v) => v != null).pop();
    if (latEl) latEl.textContent = last != null ? sqmMs(last) : "—";
    if (sum) {
      const mq = TWChart.math.median(quiet), mb = TWChart.math.median(busy);
      let html = "";
      if (s.t.length) html += `<span title="Highest share of the shaping limits used in this range (download / upload)">peak <b>${Math.round(pkDn * 100)} %</b> / <b>${Math.round(pkUp * 100)} %</b> of the limits</span>`;
      if (mb != null && mq != null) html += `<span title="Median latency while the line was quiet (< 10 % of a limit) vs busy (>= 50 %): flat = shaping works">quiet <b>${esc(sqmMs(mq))}</b> · busy <b>${esc(sqmMs(mb))}</b> (${mb - mq >= 0 ? "+" : ""}${esc(sqmMs(mb - mq))})</span>`;
      else if (s.t.length) html += `<span class="muted">no busy periods in this ${esc(SQM_RANGES[h.range].word)}</span>`;
      sum.innerHTML = html;
    }
  }

  function sqmMainTip(i, plain) {
    const v = sqm.v.main;
    if (!v || i < 0 || i >= v.s.t.length) return "";
    const s = v.s, f = TWChart.fmt, lim = v.h.limits || {};
    const when = f.span(s.t[i], s.dur[i]);
    const pct = (x, l) => (l ? ` (${(100 * x / l).toFixed(x / l < 0.1 ? 1 : 0)} % of limit)` : "");
    const lat = s.lat[i] != null ? sqmMs(s.lat[i]) + (s.latMax[i] != null ? `, max ${sqmMs(s.latMax[i])}` : "") : "—";
    const jit = s.jit[i] != null ? sqmMs(s.jit[i]) : "—";
    const loss = s.loss[i] ? ` · loss ${s.loss[i]} %` : "";
    if (plain) return `${when}: download ${f.bits(s.rx[i])}${pct(s.rx[i], lim.down)}, upload ${f.bits(s.tx[i])}${pct(s.tx[i], lim.up)}, latency ${lat}, jitter ${jit}${loss}`;
    return `<div class="twc-tip-h">${esc(when)}</div>` +
      `<div class="twc-tip-row"><i style="--c:var(--accent)"></i>↓ download<b class="bw-dn">${esc(f.bits(s.rx[i]))}</b></div>` +
      (lim.down ? `<div class="twc-tip-row sqm-tip-sub"><i></i>${esc(pct(s.rx[i], lim.down).slice(2, -1))}</div>` : "") +
      `<div class="twc-tip-row"><i style="--c:var(--amber)"></i>↑ upload<b class="bw-up">${esc(f.bits(s.tx[i]))}</b></div>` +
      (lim.up ? `<div class="twc-tip-row sqm-tip-sub"><i></i>${esc(pct(s.tx[i], lim.up).slice(2, -1))}</div>` : "") +
      `<div class="twc-tip-row"><i style="--c:var(--h-purple)"></i>latency<b>${esc(lat)}</b></div>` +
      `<div class="twc-tip-row"><i></i>jitter<b>${esc(jit)}${esc(loss)}</b></div>`;
  }

  function sqmTinNames(h, d, rows) {
    const n = (rows.find((r) => r) || [[]])[0].length;
    const given = ((h && h.tins) || {})[d] || [];
    return given.length === n ? given : Array.from({ length: n }, (_, k) => "Tin " + k);
  }
  function sqmTinColor(name, k) { return SQM_TIN_COLORS[name] || SQM_SPARE_COLORS[k % SQM_SPARE_COLORS.length]; }

  function sqmRenderQueues(h) {
    const ch = sqm.charts, empty = h && h.state === "off" ? "Shaping is off" : "No CAKE statistics yet";
    ["share", "delay", "drops"].forEach((k) => { ch[k].opts.empty = empty; });
    if (!h) { ch.share.setData(null); ch.delay.setData(null); ch.drops.setData(null); return; }
    const s = sqmCols(h), rows = s[sqm.dir], step = SQM_RANGES[h.range].step;
    const names = sqmTinNames(h, sqm.dir, rows);
    const idx = s.t.map((_, i) => i).filter((i) => rows[i]);
    const x0 = h.now - h.span, x1 = h.now;
    // traffic per class (bits/s per bucket), stacked
    const sb = TWChart.math.bucket(idx.map((i) => s.t[i]), idx.map((i) => rows[i][0]), step);
    const keys = names.map((nm, k) => ({ id: "t" + k, label: nm, color: sqmTinColor(nm, k) }));
    const share = { x0, x1, step, t: sb.t, keys, values: sb.values.map((r) => r.map((b) => (b * 8) / step)), bytes: sb.values };
    // drops / marks / ACK drops per minute
    const db = TWChart.math.bucket(idx.map((i) => s.t[i]), idx.map((i) => [rows[i][2], rows[i][3], rows[i][4]]), step);
    const per = 60 / step;
    const drops = {
      x0, x1, step, t: db.t, raw: db.values,
      keys: [{ id: "drops", label: "drops", color: "--red" }, { id: "marks", label: "ECN marks", color: "--amber" },
             { id: "ack", label: "ACK filter", color: "--h-sky" }],
      values: db.values.map((r) => r.map((x) => x * per)),
    };
    // queue delay per class: average (solid) + peak (dashed), ms
    const series = [];
    names.forEach((nm, k) => {
      const t = idx.map((i) => s.t[i]), dur = idx.map((i) => s.dur[i]);
      const c = sqmTinColor(nm, k);
      series.push({ id: "av" + k, tin: k, label: nm + " average", color: c, line: true, t, dur, top: idx.map((i) => rows[i][5][k] / 1000) });
      series.push({ id: "pk" + k, tin: k, label: nm + " peak", color: c, line: true, dash: [3, 3], t, dur, top: idx.map((i) => rows[i][6][k] / 1000) });
    });
    const delay = { x0, x1, series };
    sqm.v.q = { h, names, share, drops, delay, step };
    keys.forEach((k) => ch.share.setHidden(k.id, sqm.hidden.has(k.label)));
    series.forEach((x) => ch.delay.setHidden(x.id, sqm.hidden.has(names[x.tin])));
    ch.share.setData(share.t.length ? share : null);
    ch.delay.setData(idx.length ? delay : null);
    ch.drops.setData(drops.t.length ? drops : null);
    const tot = names.map((_, k) => sb.values.reduce((a, r) => a + r[k], 0));
    const all = tot.reduce((a, b) => a + b, 0);
    const sub = document.getElementById("sqm-q-share-sub");
    if (sub) sub.textContent = sqm.dir === "down" ? "download" : "upload";
    const leg = document.getElementById("sqm-q-legend");
    const key = names.join("|") + "|" + sqm.dir + "|" + tot.map((x) => Math.round((x / (all || 1)) * 1000)).join(",");
    if (leg && leg.dataset.key !== key) {
      leg.dataset.key = key;
      TWChart.legend(leg, names.map((nm, k) => ({
        id: nm, label: nm, color: sqmTinColor(nm, k), on: !sqm.hidden.has(nm),
        title: `${nm}: ${TWChart.fmt.bytes(tot[k])} in the last ${SQM_RANGES[h.range].word}`,
        extra: `<b>${all ? ((100 * tot[k]) / all).toFixed((100 * tot[k]) / all >= 10 ? 0 : 1) : "0"} %</b>`,
      })), (id, on) => { if (on) sqm.hidden.delete(id); else sqm.hidden.add(id); sqmRender(); });
    }
  }

  function sqmShareTip(i, plain) {
    const q = sqm.v.q;
    if (!q || i < 0 || i >= q.share.t.length) return "";
    const f = TWChart.fmt, vals = q.share.values[i], tot = vals.reduce((a, b) => a + b, 0);
    const when = f.span(q.share.t[i], q.step);
    if (plain) return `${when}: ` + q.names.map((nm, k) => `${nm} ${f.bits(vals[k])}`).join(", ");
    return `<div class="twc-tip-h">${esc(when)} · ${sqm.dir === "down" ? "download" : "upload"}</div>` + q.names.map((nm, k) =>
      `<div class="twc-tip-row"><i style="--c:var(${sqmTinColor(nm, k)})"></i>${esc(nm)}<b>${esc(f.bits(vals[k]))}</b><b>${tot ? ((100 * vals[k]) / tot).toFixed(0) : 0} %</b></div>`).join("");
  }

  function sqmDelayTip(i, plain) {
    const q = sqm.v.q;
    const s0 = q && q.delay.series[0];
    if (!s0 || i < 0 || i >= s0.t.length) return "";
    const when = TWChart.fmt.span(s0.t[i], s0.dur[i]);
    const rows = q.names.map((nm, k) => [nm, k, q.delay.series[2 * k].top[i], q.delay.series[2 * k + 1].top[i]]);
    if (plain) return `${when}: ` + rows.map(([nm, , av, pk]) => `${nm} average ${sqmMs(av)}, peak ${sqmMs(pk)}`).join("; ");
    return `<div class="twc-tip-h">${esc(when)} · average / peak</div>` + rows.map(([nm, k, av, pk]) =>
      `<div class="twc-tip-row"><i style="--c:var(${sqmTinColor(nm, k)})"></i>${esc(nm)}<b>${esc(sqmMs(av))}</b><b>${esc(sqmMs(pk))}</b></div>`).join("");
  }

  function sqmDropsTip(i, plain) {
    const q = sqm.v.q;
    if (!q || i < 0 || i >= q.drops.t.length) return "";
    const when = TWChart.fmt.span(q.drops.t[i], q.step), r = q.drops.raw[i];
    if (plain) return `${when}: ${r[0]} drops, ${r[1]} ECN marks, ${r[2]} ACK-filter drops`;
    return `<div class="twc-tip-h">${esc(when)} · ${sqm.dir === "down" ? "download" : "upload"}</div>` +
      q.drops.keys.map((k, j) => `<div class="twc-tip-row"><i style="--c:var(${k.color})"></i>${esc(k.label)}<b>${esc(formatNumber(r[j]))}</b></div>`).join("") +
      (q.step !== 60 ? `<div class="twc-tip-hint">bars show the average per minute</div>` : "");
  }

  function sqmRenderTests() {
    const d = sqm.tests;
    const run = document.getElementById("sqm-t-run"), sugEl = document.getElementById("sqm-t-sug");
    const list = document.getElementById("sqm-t-list"), sub = document.getElementById("sqm-t-sub");
    if (!d || !run) return;
    const tests = d.tests || [];
    const lastT = tests[tests.length - 1];
    if (!lastT) {
      run.innerHTML = `<p class="muted sqm-t-empty">No bufferbloat tests yet. <b>Run speedtest</b> measures latency for 5 s at rest, then while the line is full in each direction, and grades the delay the load adds. <b>Line speed</b> lifts shaping and grades the line itself; <b>With shaping</b> keeps CAKE on and grades what shaping achieves.</p>`;
    } else {
      const lat = (x) => (x && x.median != null ? `${esc(sqmMs(x.median))}${x.p95 != null ? ` <span class="muted">p95 ${esc(sqmMs(x.p95))}</span>` : ""}` : "—");
      const add = (x) => (x && x.median != null && lastT.idle && lastT.idle.median != null ? ` <span class="muted">(+${esc(sqmMs(Math.max(0, x.median - lastT.idle.median)))})</span>` : "");
      run.innerHTML = `<div class="sqm-t-grade">${sqmGradeHTML(lastT.grade, true)}<div><b>Bufferbloat ${esc(lastT.grade || "—")}</b>` +
        `${lastT.added != null ? ` · +${esc(sqmMs(lastT.added))} under load` : ""}<br><span class="muted" title="${lastT.shaped ? "Measured with CAKE in place: this grades what shaping achieves" : "The line-speed test lifts shaping for a clean speed reading, so this grades the line itself; run it With shaping to grade what CAKE achieves"}">${esc(sqmWhen(lastT.t))} · ${lastT.shaped ? "with shaping on" : "Shaper was off during this test"}</span></div></div>` +
        sqmCompareHTML(tests) +
        `<dl class="sqm-t-dl"><dt>At rest</dt><dd>${lat(lastT.idle)}</dd><dt>↓ Loaded</dt><dd>${lat(lastT.dl)}${add(lastT.dl)}</dd>` +
        `<dt>↑ Loaded</dt><dd>${lat(lastT.ul)}${add(lastT.ul)}</dd>${sqmSpeedDT(lastT.shaped)}${lastT.shaped ? `<dd title="${esc(SQM_SHAPED_TIP)}">↓ ${esc(formatNumber(Math.round(lastT.down)))} · ↑ ${esc(sqmMbps(lastT.up))} <span class="muted">(≈ your limits)</span></dd>`
          : `<dd>↓ ${esc(sqmMbps(lastT.down))} · ↑ ${esc(sqmMbps(lastT.up))}</dd>`}</dl>` +
        (lastT.maxed ? `<p class="sqm-warn">${esc(sqmMaxedNote(lastT))}</p>` : "") +
        // why a suggested limit is kept: said once, here (not again after the test or under the suggestion)
        ((d.suggestion && d.suggestion.notes) || []).map((w) => `<p class="sqm-warn">${esc(w)}</p>`).join("");
    }
    const sg = d.suggestion;
    if (!sg) {
      sugEl.innerHTML = tests.length && tests.every((t) => t.shaped)
        ? '<p class="muted">Suggested limits come from <b>Line speed</b> tests only - a test with shaping on measures the limits themselves.</p>'
        : tests.length ? `<p class="muted">Suggested limits come from <b>Line speed</b> tests of the last ${esc(String(d.suggest_days || 30))} days - run one for a suggestion.</p>` : "";
    } else {
      const held = sg.held || {};
      const near = sg.current_down && sg.current_up && Math.abs(sg.down_mbit - sg.current_down) / sg.current_down < 0.02 && Math.abs(sg.up_mbit - sg.current_up) / sg.current_up < 0.02;
      const eng = sg.engine === "cloudflare" ? "built-in" : "Ookla";
      const basis = sg.runs > 1 ? `the median of the last ${sg.runs} ${eng} tests (↓ ${esc(sqmMbps(sg.measured_down))}, ↑ ${esc(sqmMbps(sg.measured_up))}; range ↓ ${esc(formatNumber(Math.round(sg.range_down[0])))}–${esc(formatNumber(Math.round(sg.range_down[1])))})`
        : `the latest ${eng} test (↓ ${esc(sqmMbps(sg.measured_down))}, ↑ ${esc(sqmMbps(sg.measured_up))})`;
      const lineOnly = tests.some((t) => t.shaped) ? " (line-speed tests only)" : "";
      const admin = isAdminUser();
      const kept = (dir) => (held[dir] ? ` <span class="muted" title="Kept at your current limit - see the note above">(kept)</span>` : "");
      sugEl.innerHTML = `<div class="sqm-t-sugh"><span>Suggested limits ↓ <b>${esc(formatNumber(sg.down_mbit))}</b>${kept("down")} ↑ <b>${esc(formatNumber(sg.up_mbit))}</b>${kept("up")} Mbps</span>` +
        (admin && !near ? `<button type="button" class="btn btn-sm btn-primary" id="sqm-sug-apply">Apply</button>` : "") + `</div>` +
        `<p class="muted">${Math.round(sg.factor * 100)} % of ${basis}${lineOnly}: CAKE has to be the slowest link to keep the queue in the router, 5–10 % under the line speed. ` +
        `${near ? (held.down || held.up ? "" : "Your limits already match.") : `Now ↓ ${esc(formatNumber(sg.current_down || 0))} ↑ ${esc(formatNumber(sg.current_up || 0))} Mbps.`}${admin ? "" : " Administrators can apply them."}</p>`;
      const btn = document.getElementById("sqm-sug-apply");
      if (btn) btn.addEventListener("click", () => sqmApplySuggestion(sg));
    }
    if (sub) sub.textContent = tests.length ? `last ${tests.length} of ${d.max}${tests.some((t) => t.shaped) ? " · ○ with shaping on" : ""}` : "";
    const rev = tests.slice().reverse();
    list.innerHTML = rev.map((t) => `<li class="sqm-t-row${t.shaped ? " sqm-t-shaped" : ""}" title="${esc(`${sqmWhen(t.t)} · ${t.shaped ? "with shaping on" : "line speed (shaping off)"} · ${sqmEngineName(t)} · grade ${t.grade || "—"} · ${t.server || "speedtest"}${sqmConnText(t)} · limits then ↓ ${t.limits && t.limits.down} ↑ ${t.limits && t.limits.up} Mbps`)}">` +
      `${sqmGradeHTML(t.grade)}<span class="muted">${sqmKindHTML(t)}${esc(sqmWhen(t.t))}</span><b>${t.added != null ? "+" + esc(sqmMs(t.added)) : "—"}</b>` +
      `<span class="sqm-t-speed"${t.shaped ? ` title="${esc(`${SQM_SHAPED_LABEL}: ${SQM_SHAPED_TIP}`)}"` : ""}>↓ ${esc(formatNumber(Math.round(t.down)))}${t.maxed && (t.maxed_dirs || ["down"]).includes("down") ? "+" : ""} ↑ ${esc(formatNumber(Math.round(t.up)))}${t.maxed && (t.maxed_dirs || []).includes("up") ? "+" : ""}</span></li>`).join("") ||
      `<li class="sqm-t-row muted">The history fills as tests run.</li>`;
    const n = tests.length;
    const view = {
      x0: 0, x1: Math.max(n, 12), step: 1, t: tests.map((_, i) => i),
      keys: SQM_GRADE_GROUPS.map((g) => ({ id: g.id, label: g.label, color: g.color })),
      values: tests.map((t) => SQM_GRADE_GROUPS.map((g) => (g.grades.includes(t.grade) ? Math.max(0.5, t.added || 0) : 0))),
      rings: tests.map((t, i) => (t.shaped ? i : -1)).filter((i) => i >= 0),
    };
    sqm.v.tests = tests;
    sqm.charts.tests.setData(n ? view : null);
  }

  const SQM_LINE_CONFIRM = "Uses the full internet connection for about a minute with traffic shaping off — others on the network may notice lag (video calls, games). Nobody is disconnected. Tip: \"With shaping\" is gentler and fine any time.";
  // "With shaping" runs measure the limits, not the line (Line speed lifts the shaper for that)
  const SQM_SHAPED_LABEL = "Shaped throughput (≈ your limits)";
  const SQM_SHAPED_TIP = "Measured through the shaper — not your line speed; use Line speed for that";
  function sqmSpeedDT(shaped) {
    return shaped ? `<dt class="sqm-t-shl" title="${esc(SQM_SHAPED_TIP)}">Shaped throughput</dt>` : "<dt>Speed</dt>";
  }
  function sqmEngineName(t) { return t && t.engine === "cloudflare" ? "built-in (Cloudflare)" : "Ookla"; }
  // the built-in test had every connection busy and the speed was still rising (as api_server.py sqm_maxed_note)
  function sqmMaxedNote(t) {
    const dirs = t.maxed_dirs || ["down"], d = dirs.includes("down") ? "down" : "up";
    const n = (t.streams && t.streams[d]) || 32;
    return `Your line${d === "down" ? "" : "'s upload"} may be faster than this test can measure (all ${n} connections busy). Compare with Ookla or a wired PC.`;
  }
  function sqmConnText(t) {
    if (!t || !t.streams || t.streams.down == null) return "";
    const ps = t.per_stream_mbps || {};
    return ` · ${t.streams.down} connections down${ps.down != null ? ` (~${formatNumber(Math.round(ps.down))} Mbps each)` : ""}, ${t.streams.up != null ? t.streams.up : "—"} up${t.maxed ? " · may be faster than measured" : ""}`;
  }

  // "Line: D → With shaping: A+" from the newest run of each kind
  function sqmCompareHTML(tests) {
    const line = tests.filter((t) => !t.shaped).pop(), shaped = tests.filter((t) => t.shaped).pop();
    if (!line || !shaped) return "";
    return `<p class="sqm-t-cmp" title="Newest line-speed test (${esc(sqmWhen(line.t))}) vs newest test with shaping on (${esc(sqmWhen(shaped.t))})">` +
      `Line: ${sqmGradeHTML(line.grade)} <span class="sqm-t-cmp-to">→</span> With shaping: ${sqmGradeHTML(shaped.grade)}</p>`;
  }

  function sqmTestTip(i, plain) {
    const t = (sqm.v.tests || [])[i];
    if (!t) return "";
    const lat = (x) => (x && x.median != null ? sqmMs(x.median) : "—");
    const kind = (t.shaped ? "with shaping on" : "line speed, shaping off") + " · " + sqmEngineName(t);
    if (plain) return `${sqmWhen(t.t)}, ${kind}: grade ${t.grade || "none"}, ${t.added != null ? "+" + sqmMs(t.added) : "no latency figure"}, ${t.shaped ? SQM_SHAPED_LABEL.toLowerCase() + ": " : ""}download ${sqmMbps(t.down)}, upload ${sqmMbps(t.up)}`;
    return `<div class="twc-tip-h">${esc(sqmWhen(t.t))} · ${esc(kind)}</div><div class="twc-tip-total">${sqmGradeHTML(t.grade)} <b>${t.added != null ? "+" + esc(sqmMs(t.added)) : "—"}</b></div>` +
      `<div class="twc-tip-row"><i></i>at rest<b>${esc(lat(t.idle))}</b></div><div class="twc-tip-row"><i></i>↓ loaded<b>${esc(lat(t.dl))}</b></div>` +
      `<div class="twc-tip-row"><i></i>↑ loaded<b>${esc(lat(t.ul))}</b></div><div class="twc-tip-row"><i></i>${t.shaped ? "shaped throughput" : "speed"}<b>↓ ${esc(sqmMbps(t.down))}</b><b>↑ ${esc(sqmMbps(t.up))}</b></div>`;
  }

  async function sqmApplyLimits(down, up) {
    els.sqmHint.textContent = els.sqmHint.title = "Applying…";
    try {
      const d = await postJSON("/api/sqm", { down_mbit: down, up_mbit: up });
      if (!d.ok) throw new Error(d.error || "apply failed");
      els.sqmHint.textContent = els.sqmHint.title = "Applied — shaping active.";
      sqm.cache = {};
      refreshSqm();
      sqmTestsFetch(true);
    } catch (err) {
      els.sqmHint.textContent = els.sqmHint.title = err.message;
    }
  }

  async function sqmApplySuggestion(sg) {
    if (!isAdminUser()) return;
    const msg = `Set the shaping limits to ↓ ${sg.down_mbit} / ↑ ${sg.up_mbit} Mbps (now ↓ ${sg.current_down} / ↑ ${sg.current_up})? CAKE is set up again with the new limits — a second without shaping.`;
    if (!(await window.twConfirm(msg, { title: "Apply suggested limits", ok: "Apply limits" }))) return;
    els.sqmDownIn.value = sg.down_mbit;
    els.sqmUpIn.value = sg.up_mbit;
    sqmApplyLimits(sg.down_mbit, sg.up_mbit);
  }

  function setSysTab(pane) {
    document.querySelectorAll("#sys-subtabs .fw-subtab").forEach((b) =>
      b.classList.toggle("active", b.dataset.sysPane === pane));
    document.querySelectorAll("#view-system .fw-pane[data-sys-pane]").forEach((p) => {
      p.hidden = p.dataset.sysPane !== pane;
    });
    if (pane === "plugins") {
      loadPluginsView();
      loadAvailablePlugins();
    }
    if (pane === "alerts") {
      refreshAlertsPage();
      showAlertSettings();
      refreshAlertTypes();
    }
  }
  document.querySelectorAll("#sys-subtabs .fw-subtab").forEach((btn) => {
    btn.addEventListener("click", () => setSysTab(btn.dataset.sysPane));
  });

  function bindSqm() {
    if (!els.sqmApply) return;
    els.sqmApply.addEventListener("click", () => {
      sqmApplyLimits(parseInt(els.sqmDownIn.value, 10), parseInt(els.sqmUpIn.value, 10));
    });
    const engCopy = document.getElementById("sqm-engine-copy"), engCmd = document.getElementById("sqm-engine-cmd");
    if (engCopy && engCmd) engCopy.addEventListener("click", async () => {
      const ok = await copyLogText(engCmd.textContent.trim());
      engCopy.textContent = ok ? "Copied" : "Copy failed";
      setTimeout(() => { engCopy.textContent = "Copy"; }, 1500);
    });
    let pollTimer = null;
    const pollTest = async () => {
      try {
        const s = await fetchJSON("/api/sqm/speedtest/status");
        if (s.running) {
          state.sqmTestRunning = true;
          els.sqmTestStage.textContent = s.stage || "Running…";
          pollTimer = setTimeout(pollTest, 3000);
          return;
        }
        clearTimeout(pollTimer);
        pollTimer = null;
        state.sqmTestRunning = false;
        els.sqmTest.disabled = false;
        if (s.error) {
          els.sqmTestStage.textContent = "Error: " + s.error;
          return;
        }
        const r = s.result;
        if (!r) {
          els.sqmTestStage.textContent = "No result.";
          return;
        }
        // the line above the figures labels them: through the shaper (≈ the limits) or the line itself
        els.sqmTestStage.textContent = `Done — ${r.shaped ? SQM_SHAPED_LABEL : "Shaper was off during this test"} · ${r.server || "speedtest"}`;
        els.sqmTestStage.title = r.shaped ? SQM_SHAPED_TIP : "";
        const sug = r.suggestion || {};
        const bb = r.bufferbloat || {};
        const warns = (r.warnings || []).concat(sug.warnings || []).map((w) => `<p class="sqm-warn">${esc(w)}</p>`).join("");
        els.sqmTestResult.innerHTML = `
          <div class="sqm-t-res">
            <span${r.shaped ? ` title="${esc(SQM_SHAPED_TIP)}"` : ""}>↓ <b>${r.down_mbps != null ? esc(String(r.down_mbps)) + " Mbps" : "—"}</b></span>
            <span${r.shaped ? ` title="${esc(SQM_SHAPED_TIP)}"` : ""}>↑ <b>${r.up_mbps != null ? esc(String(r.up_mbps)) + " Mbps" : "—"}</b></span>
            ${r.packet_loss != null || !r.shaped ? `<span>loss <b>${r.packet_loss != null ? esc(String(r.packet_loss)) + "%" : "—"}</b></span>` : ""}
            ${bb.grade ? `<span>bufferbloat ${sqmGradeHTML(bb.grade)} <b>+${esc(sqmMs(bb.added_ms || 0))}</b></span>` : ""}
            ${r.result_url ? `<a class="muted" href="${esc(r.result_url)}" target="_blank" rel="noopener">speedtest result</a>` : ""}
          </div>
          ${warns}`;
        sqm.cache = {};
        sqmTestsFetch(true);
      } catch (err) {
        state.sqmTestRunning = false;
        els.sqmTestStage.textContent = "Poll error: " + err.message;
        els.sqmTest.disabled = false;
      }
    };
    els.sqmTest.addEventListener("click", async () => {
      const shaped = sqm.mode === "shaped";
      const engine = sqm.engine === "ookla" ? "ookla" : "cloudflare";
      // Line speed fills the whole connection with shaping off: ask first. With shaping: no dialog
      if (!shaped && !(await window.twConfirm(SQM_LINE_CONFIRM, { title: "Run a line-speed test?", ok: "Run test", danger: false }))) return;
      els.sqmTest.disabled = true;
      if (sqm.view !== "tests") sqmSetView("tests");
      els.sqmTestBox.hidden = false;
      els.sqmTestResult.innerHTML = "";
      els.sqmTestStage.textContent = "Starting…";
      els.sqmTestStage.title = "";
      try {
        await postJSON("/api/sqm/speedtest/start", shaped ? { engine, shaped: true } : { engine });
        state.sqmTestRunning = true;
        pollTimer = setTimeout(pollTest, 3000);
      } catch (err) {
        state.sqmTestRunning = false;
        els.sqmTestStage.textContent = err.message;
        els.sqmTest.disabled = false;
      }
    });
  }

  async function refreshPools() {
    if (!els.sysPoolsBody) return;
    try {
      const d = await fetchJSON("/api/dhcp/subnets");
      if (!d.ok) throw new Error(d.error || "pools unavailable");
      state.poolCandidates = d.interfaces || [];
      els.sysPoolsBody.innerHTML = (d.subnets || []).map((s) => {
        const svc = s.serving_ifaces || [];
        let ifaceCell;
        if (!s.interface) {
          ifaceCell = `<span class="muted" title="No interface bound — Kea serves this on any matching interface">auto</span>`;
        } else if (svc.length && !svc.includes(s.interface)) {
          ifaceCell = `<b class="mono">${esc(s.interface)}</b> <span class="badge badge-err" title="Bound interface holds no address in this subnet">stale</span>`;
        } else {
          ifaceCell = `<b class="mono">${esc(s.interface)}</b>`;
        }
        return `
      <tr>
        <td>${ifaceCell}</td>
        <td class="mono">${esc(s.subnet || "—")}</td>
        <td class="mono">${(s.pools || []).map(esc).join("<br>") || "—"}</td>
        <td class="mono">${esc(s.router || "—")}</td>
        <td class="mono">${esc(s.dns || "—")}</td>
        <td>${s.reservations != null ? s.reservations : "—"}</td>
        <td>${d.managed ? "" : actBtn("edit", "Edit pool", `data-key="${s.key}"`, "pool-edit")}</td>
      </tr>`;
      }).join("") || `<tr><td colspan="7" class="muted">No DHCP pools configured. Add one for a LAN interface.</td></tr>`;
      // 3.6.4: on a setup that Interfaces manages, a network's range, DNS servers and lease time
      // are edited in one place, Interfaces > Networks; this table is then a read-only summary.
      // An install that still runs the old setup keeps the editor here (it has no Networks form).
      els.sysPoolsNote.innerHTML = `${(d.subnets || []).length} pool(s)` + (d.managed
        ? ' · read-only here: change the range, DNS servers, lease time and domain on <a href="#interfaces">Interfaces → Networks</a>' : "");
      if (els.sysPoolAdd) els.sysPoolAdd.hidden = !!d.managed;
      els.sysPoolsBody.querySelectorAll(".pool-edit").forEach((btn) => {
        btn.addEventListener("click", () => openPoolForm(btn.dataset.key));
      });
    } catch (err) {
      els.sysPoolsBody.innerHTML = `<tr><td colspan="7" class="muted">Pools error: ${esc(err.message)}</td></tr>`;
    }
  }

  function fillPoolIfaces(selected) {
    const sel = document.getElementById("dhcp-f-iface");
    sel.innerHTML = (state.poolCandidates || []).map((c) =>
      `<option value="${esc(c.name)}"${c.name === selected ? " selected" : ""}>${esc(c.name)}${c.is_wan ? " (WAN)" : ""} — ${(c.nets || []).map(esc).join(", ")}</option>`).join("");
    if (selected && ![...(sel.options)].some((o) => o.value === selected)) {
      const opt = document.createElement("option");
      opt.value = selected;
      opt.textContent = selected + " (not currently addressed)";
      sel.appendChild(opt);
      sel.value = selected;
    }
  }

  const openPoolForm = async (key) => {
    const modal = document.getElementById("dhcp-form-modal");
    const hint = document.getElementById("dhcp-form-hint");
    document.getElementById("dhcp-form-title").textContent =
      (key === undefined || key === null || key === "") ? "Add DHCP Pool" : "Edit DHCP Pool";
    document.getElementById("dhcp-f-key").value = (key === undefined || key === null) ? "" : key;
    hint.textContent = "Loading…";
    modal.hidden = false;
    try {
      const d = await fetchJSON("/api/dhcp/subnets");
      if (!d.ok) throw new Error(d.error || "load failed");
      state.poolCandidates = d.interfaces || [];
      const s = (d.subnets || []).find((x) => String(x.key) === String(key));
      fillPoolIfaces(s ? s.interface : ((d.interfaces || []).find((c) => !c.is_wan) || {}).name);
      const pool = s && s.pools && s.pools[0] ? String(s.pools[0]).split("-") : ["", ""];
      document.getElementById("dhcp-f-subnet").value = (s && s.subnet) || "";
      document.getElementById("dhcp-f-start").value = (pool[0] || "").trim();
      document.getElementById("dhcp-f-end").value = (pool[1] || "").trim();
      document.getElementById("dhcp-f-router").value = (s && s.router) || "";
      document.getElementById("dhcp-f-dns").value = (s && s.dns) || "";
      document.getElementById("dhcp-f-domain").value = (s && s.domain) || "";
      document.getElementById("dhcp-f-lease").value = (s && s.lease_time) || "";
      hint.textContent = s
        ? `${s.reservations || 0} static reservation(s) kept. Changes reload Kea automatically.`
        : "The interface must already hold an address in the subnet. Changes reload Kea automatically.";
    } catch (err) {
      hint.textContent = err.message;
    }
  };

  function bindHostEdit() {
    els.sysHostEdit.addEventListener("click", () => {
      if (state.editingHost) return;
      state.editingHost = true;
      els.sysHost.innerHTML = `
        <span class="host-editor">
          <input type="text" id="host-input" value="${esc(state.sysHostname)}" maxlength="63" autocomplete="off" spellcheck="false">
          <button class="host-save" type="button">Save</button>
          <button class="host-cancel" type="button">Cancel</button>
        </span>`;
      const input = document.getElementById("host-input");
      input.focus();
      input.select();
      const close = (save) => {
        state.editingHost = false;
        if (save) {
          const val = input.value.trim();
          if (val) {
            els.sysHost.textContent = val;
            postJSON("/api/system/hostname", { hostname: val })
              .then(() => refreshSystem())
              .catch((err) => showBanner(true, "Hostname: " + err.message));
            return;
          }
        }
        els.sysHost.textContent = state.sysHostname || "—";
      };
      input.addEventListener("keydown", (e) => {
        if (e.key === "Enter") close(true);
        else if (e.key === "Escape") close(false);
      });
      els.sysHost.querySelector(".host-save").addEventListener("click", () => close(true));
      els.sysHost.querySelector(".host-cancel").addEventListener("click", () => close(false));
    });
  }

  function bindConfigEdit() {
    const openCfg = async (kind, title) => {
      state.cfgTarget = kind;
      els.cfgModalTitle.textContent = title;
      els.cfgModalHint.textContent = "";
      els.cfgModalText.value = "Loading…";
      els.cfgModal.hidden = false;
      els.cfgModalSave.disabled = false;
      try {
        const data = await fetchJSON(`/api/system/${kind}-config`);
        if (!data.ok) throw new Error(data.error || "load failed");
        els.cfgModalText.value = data.content;
        els.cfgModalHint.className = "muted cfg-hint";
        els.cfgModalHint.textContent = data.path;
      } catch (err) {
        els.cfgModalHint.className = "muted cfg-hint cfg-hint-err";
        els.cfgModalHint.textContent = err.message;
      }
    };
    const closeCfg = () => {
      els.cfgModal.hidden = true;
      state.cfgTarget = null;
      els.cfgModalSave.disabled = false;
    };
    const closeDhcpForm = () => {
      document.getElementById("dhcp-form-modal").hidden = true;
    };
    const openUnboundForm = async () => {
      const modal = document.getElementById("unbound-form-modal");
      const hint = document.getElementById("unbound-form-hint");
      hint.textContent = "Loading…";
      modal.hidden = false;
      try {
        const d = await fetchJSON("/api/system/unbound-form");
        if (!d.ok) throw new Error(d.error || "load failed");
        document.getElementById("unbound-f-ifaces").value = (d.interfaces || []).join("\n");
        document.getElementById("unbound-f-port").value = d.port != null ? d.port : 53;
        document.getElementById("unbound-f-ip4").checked = !!d.do_ip4;
        document.getElementById("unbound-f-ip6").checked = !!d.do_ip6;
        document.getElementById("unbound-f-fwd").value = (d.forwarders || []).join("\n");
        hint.textContent = "Mode: " + (d.mode || "recursive") + ". Empty forwarders = recursive resolution.";
      } catch (err) {
        hint.textContent = err.message;
      }
    };
    const closeUnboundForm = () => {
      document.getElementById("unbound-form-modal").hidden = true;
    };

    els.sysEditKea.addEventListener("click", () => openCfg("kea", "Edit Kea DHCP config"));
    els.sysPoolAdd.addEventListener("click", () => openPoolForm(null));
    document.getElementById("dhcp-form-close").addEventListener("click", closeDhcpForm);
    document.getElementById("dhcp-form-cancel").addEventListener("click", closeDhcpForm);
    document.getElementById("unbound-form-close").addEventListener("click", closeUnboundForm);
    document.getElementById("unbound-form-cancel").addEventListener("click", closeUnboundForm);
    document.getElementById("dhcp-raw-btn").addEventListener("click", () => {
      closeDhcpForm();
      openCfg("kea", "Edit Kea DHCP config");
    });
    document.getElementById("unbound-raw-btn").addEventListener("click", () => {
      closeUnboundForm();
      openCfg("unbound", "Edit Unbound config");
    });
    document.getElementById("dhcp-form-save").addEventListener("click", async () => {
      const hint = document.getElementById("dhcp-form-hint");
      hint.textContent = "Saving…";
      try {
        const d = await postJSON("/api/dhcp/subnets", {
          key: document.getElementById("dhcp-f-key").value.trim(),
          interface: document.getElementById("dhcp-f-iface").value,
          subnet: document.getElementById("dhcp-f-subnet").value.trim(),
          pool_start: document.getElementById("dhcp-f-start").value.trim(),
          pool_end: document.getElementById("dhcp-f-end").value.trim(),
          router: document.getElementById("dhcp-f-router").value.trim(),
          dns: document.getElementById("dhcp-f-dns").value.trim(),
          domain: document.getElementById("dhcp-f-domain").value.trim(),
          lease_time: document.getElementById("dhcp-f-lease").value.trim(),
        });
        if (!d.ok) throw new Error(d.error || "save failed");
        hint.textContent = "Saved." + ((d.warnings || []).length ? " " + d.warnings.join(" ") : "");
        closeDhcpForm();
        refreshPools();
      } catch (err) {
        hint.textContent = err.message;
      }
    });
    document.getElementById("unbound-form-save").addEventListener("click", async () => {
      const hint = document.getElementById("unbound-form-hint");
      hint.textContent = "Saving…";
      try {
        const d = await postJSON("/api/system/unbound-form", {
          interfaces: document.getElementById("unbound-f-ifaces").value,
          port: document.getElementById("unbound-f-port").value.trim(),
          do_ip4: document.getElementById("unbound-f-ip4").checked,
          do_ip6: document.getElementById("unbound-f-ip6").checked,
          forwarders: document.getElementById("unbound-f-fwd").value,
        });
        if (!d.ok) throw new Error(d.error || "save failed");
        hint.textContent = "Saved.";
        closeUnboundForm();
        refreshSystem();
      } catch (err) {
        hint.textContent = err.message;
      }
    });
    els.cfgModalClose.addEventListener("click", closeCfg);
    els.cfgModalCancel.addEventListener("click", closeCfg);
    els.cfgModal.addEventListener("click", (e) => {
      if (e.target === els.cfgModal) closeCfg();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !els.cfgModal.hidden) closeCfg();
    });

    els.cfgModalSave.addEventListener("click", async () => {
      const kind = state.cfgTarget;
      if (!kind) return;
      if (!(await window.twConfirm("Save changes and restart the service? A backup of the current file is made first."))) return;
      els.cfgModalSave.disabled = true;
      try {
        const data = await postJSON(`/api/system/${kind}-config`, { content: els.cfgModalText.value });
        els.cfgModalSave.disabled = false;
        els.cfgModalHint.className = "muted cfg-hint cfg-hint-ok";
        els.cfgModalHint.textContent = "Saved. Backup: " + data.backup;
        setTimeout(closeCfg, 900);
        refreshSystem();
      } catch (err) {
        els.cfgModalSave.disabled = false;
        els.cfgModalHint.className = "muted cfg-hint cfg-hint-err";
        els.cfgModalHint.textContent = err.message;
      }
    });
  }

  async function uploadSystemBackupExamine(buf, passphrase) {
    const headers = { "Content-Type": "application/octet-stream" };
    // percent-encoded so any passphrase survives an HTTP header; never in the URL (access logs)
    if (passphrase) headers["X-Backup-Passphrase"] = encodeURIComponent(passphrase);
    const res = await fetch("/api/backups/system/upload", {
      method: "POST",
      headers,
      body: buf,
      cache: "no-store",
    });
    if (res.status === 401) handleSessionExpired();
    let data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    if (!data || !data.ok) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.data = data;
      throw err;
    }
    return data;
  }

  let bkMsgTimer = null;
  let bkMsgCard = null;

  const bkSmooth = () => (window.matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth");

  function bkActivePane() {
    return document.querySelector('#view-backups .fw-pane[data-bk-pane]:not([hidden])');
  }

  // Messages are shown inline in the card the user last worked in (or the
  // given card), never as a floating toast. Errors stay until dismissed or
  // replaced; confirmations clear themselves after a while.
  function bkMsgHost(host) {
    let card = host || bkMsgCard;
    if (!card || !card.isConnected || card.closest("[hidden]")) {
      const pane = bkActivePane();
      card = pane ? pane.querySelector(".bk-card") : null;
    }
    return card;
  }

  function setBkSysMsg(msg, err, host) {
    const box = els.bkSysMsg;
    if (!box) return;
    if (bkMsgTimer) { clearTimeout(bkMsgTimer); bkMsgTimer = null; }
    if (!msg) {
      box.hidden = true;
      box.innerHTML = "";
      box.className = "bk-msg";
      return;
    }
    const card = bkMsgHost(host);
    if (card && box.parentElement !== card) card.appendChild(box);
    box.className = "bk-msg " + (err ? "bk-msg-err" : "bk-msg-ok");
    box.innerHTML = `<span class="bk-msg-text"></span><button type="button" class="bk-msg-x" aria-label="Dismiss message">✕</button>`;
    box.firstElementChild.textContent = msg;
    box.hidden = false;
    if (els.bkLive) {
      els.bkLive.setAttribute("aria-live", err ? "assertive" : "polite");
      els.bkLive.textContent = msg;
    }
    if (!err) bkMsgTimer = setTimeout(() => setBkSysMsg(""), 15000);
    const r = box.getBoundingClientRect();
    if (card && (r.bottom > window.innerHeight || r.top < 70)) box.scrollIntoView({ block: "nearest", behavior: bkSmooth() });
  }

  function updateBackupFileHint() {
    const file = els.bkSysFile.files && els.bkSysFile.files[0];
    if (els.bkSysUpload) els.bkSysUpload.disabled = !file;
    if (els.bkSysFileHint) {
      els.bkSysFileHint.textContent = file
        ? `${file.name} · ${formatBytes(file.size)}`
        : "Choose a .tar.gz — or drop one here.";
    }
  }

  const BK_INTEG = {
    verified: ["Verified", "ok", "Every file matches the SHA256SUMS inside the archive"],
    damaged: ["Damaged", "err", "Does not match its checksums: do not restore from it"],
    "no-manifest": ["No checksums", "muted", "Older backup without SHA256SUMS: readable, but its files cannot be checked"],
    unchecked: ["Unchecked", "muted", "Not verified yet: use Verify"],
    unverified: ["No .sha256", "muted", "Copy on the stick without a .sha256 file"],
  };

  function bkIntegBadge(status, checked) {
    const [label, cls, title] = BK_INTEG[status] || BK_INTEG.unchecked;
    const when = checked ? ` (checked ${new Date(checked * 1000).toLocaleString()})` : "";
    return `<span class="bk-integ bk-integ-${cls}" title="${esc(title + when)}">${label}</span>`;
  }

  function bkWhen(ts) {
    return ts ? new Date(ts * 1000).toLocaleString() : "—";
  }

  let bkSchedDirty = false;
  let bkStaleDirty = false;
  let bkLastStatus = null;

  function syncBkSchedForm() {
    els.bkSchedWdWrap.hidden = els.bkSchedFreq.value !== "weekly";
    const off = !els.bkSchedOn.checked;
    [els.bkSchedFreq, els.bkSchedWd, els.bkSchedTime].forEach((x) => { x.disabled = off; });
  }

  function renderBkSettings(d) {
    const sc = d.schedule || {};
    if (!bkSchedDirty && sc.time) {
      els.bkSchedOn.checked = !!sc.enabled;
      els.bkSchedFreq.value = sc.freq || "daily";
      els.bkSchedWd.value = String(sc.weekday != null ? sc.weekday : 6);
      els.bkSchedTime.value = sc.time;
      els.bkUsbAfter.checked = !!d.usb_after;
      syncBkSchedForm();
    }
    if (!bkStaleDirty) els.bkStaleDays.value = d.stale_days || 8;
    if (els.bkStaleStatus) els.bkStaleStatus.textContent = `Now: ${d.stale_days || 8} days`;
    let st = sc.enabled && sc.next ? `Next: ${bkWhen(sc.next)}` : "Automatic backups are off";
    if (sc.last_attempt) {
      st += ` · last run ${bkWhen(sc.last_attempt)}: ` +
        (sc.last_ok ? "succeeded" : `failed (${sc.last_error || "see the Backups tab"})`);
    }
    els.bkSchedStatus.textContent = st;
    els.bkSchedStatus.classList.toggle("bk-msg-err", !!(sc.last_attempt && !sc.last_ok));

    const e = d.encryption || {};
    els.bkEncStatus.innerHTML = !e.available && !e.enabled
      ? `<span class="bk-pill bk-pill-err">Unavailable</span> gpg is not installed — install the <code>gnupg</code> package to enable encryption.`
      : e.enabled
        ? `<span class="bk-pill bk-pill-ok">On</span> Passphrase set ${esc(bkWhen(e.set_at))}. Downloads and USB copies are encrypted (<code>….tar.gz.gpg</code>); archives on this router stay readable for browsing and restore.`
        : `<span class="bk-pill bk-pill-warn">Off</span> Downloads and USB copies are not encrypted. Set a passphrase to encrypt them (GnuPG, AES-256).`;
    els.bkEncRemove.hidden = !e.enabled;
    els.bkEncSet.textContent = e.enabled ? "Change passphrase" : "Set passphrase";
    renderBkUsb(d.usb, d);
  }

  function bkKv(rows) {
    return rows.map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join("");
  }

  function renderBkUsb(u, d) {
    if (!u) return;
    const dev = u.device || {};
    const rows = [];
    rows.push(["Stick", u.present
      ? `<span class="bk-pill bk-pill-ok">Attached</span> <span class="mono">${esc(dev.path || "")}</span> ` +
        `<span class="muted">${esc([dev.model, dev.tran ? dev.tran.toUpperCase() : dev.type, dev.fstype].filter(Boolean).join(" · "))}` +
        `${dev.size ? " · " + formatBytes(dev.size) : ""}${dev.free != null ? " · " + formatBytes(dev.free) + " free" : ""}</span>`
      : `<span class="bk-pill">Not attached</span> <span class="muted">Plug in the stick labelled <code>${esc(u.label || "TUXWALL-BACKUP")}</code></span>`]);
    if (u.error) rows.push(["Problem", `<span class="bk-msg-err">${esc(u.error)}</span>`]);
    const lc = u.last_copy;
    rows.push(["Last copy", lc
      ? `${esc(bkWhen(lc.time))} <span class="muted">(${esc(formatRelative(lc.time))}${lc.trigger === "scheduled" ? ", scheduled" : ""})</span><br>` +
        `<span class="mono">${esc(lc.file)}</span>${lc.encrypted ? " · encrypted" : ""} ${bkIntegBadge("verified")}` +
        (lc.skipped ? ` <span class="muted">· was already there</span>` : "") +
        (lc.warning ? `<br><span class="bk-msg-err">${esc(lc.warning)}</span>` : "")
      : `<span class="muted">No copy made from this dashboard yet</span>`]);
    const lk = u.last_check;
    if (lk || lc) {
      const n = lk ? lk.copies : lc.copies;
      const free = lk ? lk.free : lc.free;
      rows.push(["On the stick", `${n} cop${n === 1 ? "y" : "ies"} · ${formatBytes(free || 0)} free` +
        (lk ? ` <span class="muted">(checked ${esc(formatRelative(lk.time))})</span>` : "") +
        (lk && lk.damaged ? ` · <span class="bk-msg-err">${lk.damaged} damaged</span>` : "")]);
    }
    const le = u.last_error;
    if (le && (!lc || le.time > lc.time)) {
      rows.push(["Last attempt", `<span class="bk-msg-err">Failed ${esc(bkWhen(le.time))}: ${esc(le.error)}</span>`]);
    }
    els.bkUsbStatus.innerHTML = bkKv(rows);
    if (!els.bkUsbCopy.dataset.busy) els.bkUsbCopy.disabled = !u.present || !!(d && d.running);
    if (!els.bkUsbCheck.dataset.busy) els.bkUsbCheck.disabled = !u.present;
  }

  // ---- Status header (stat cards) ----
  const BK_TONES = ["green", "amber", "red", "blue", "purple", "teal"];

  function bkStat(key, value, sub, tone) {
    const v = document.getElementById("bk-st-" + key);
    const s = document.getElementById("bk-st-" + key + "-sub");
    const card = document.getElementById("bk-st-" + key + "-card");
    if (v) v.textContent = value;
    if (s) s.textContent = sub || "";
    if (card && tone) {
      BK_TONES.forEach((t) => card.classList.toggle("stat-c-" + t, t === tone));
      card.dataset.tone = tone;
    }
  }

  function renderBkStats(d) {
    const sys = (d.backups || []).slice().sort((a, b) => (b.time || 0) - (a.time || 0));
    const newest = sys[0];
    const staleDays = d.stale_days || 8;
    if (d.running) {
      bkStat("last", "Running", `${d.pct || 0}% · ${d.step || "working"}`, "blue");
    } else if (!newest) {
      bkStat("last", "Never", "No system backup yet", "red");
    } else {
      const ageDays = (Date.now() / 1000 - newest.time) / 86400;
      const integ = (BK_INTEG[newest.integrity] || BK_INTEG.unchecked)[0];
      const lr = d.last_run;
      if (lr && lr.ok === false) bkStat("last", formatRelative(newest.time), "Last run failed", "red");
      else if (newest.integrity === "damaged") bkStat("last", formatRelative(newest.time), "Damaged", "red");
      else if (ageDays > staleDays) bkStat("last", formatRelative(newest.time), `Stale · over ${staleDays} days`, "amber");
      else bkStat("last", formatRelative(newest.time), integ, newest.integrity === "verified" ? "green" : "blue");
    }
    const others = d.others || [];
    const total = sys.concat(others).reduce((s, b) => s + (b.size || 0), 0);
    bkStat("size", formatBytes(total),
      `${sys.length} backup${sys.length === 1 ? "" : "s"}${others.length ? ` · ${others.length} other` : ""}`, "blue");

    const sc = d.schedule || {};
    if (sc.enabled && sc.next) {
      const nx = new Date(sc.next * 1000);
      const tomorrow = new Date(); tomorrow.setDate(tomorrow.getDate() + 1);
      const day = nx.toDateString() === new Date().toDateString() ? "today"
        : nx.toDateString() === tomorrow.toDateString() ? "tomorrow"
          : nx.toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short" });
      const failed = sc.last_attempt && !sc.last_ok;
      bkStat("next", nx.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }),
        failed ? `${day} · last run failed` : `${day} · ${sc.freq === "weekly" ? "weekly" : "daily"}`, failed ? "red" : "purple");
    } else {
      bkStat("next", "Off", "Automatic backups disabled", "amber");
    }

    const ret = d.retention || {};
    const pinned = (d.pinned || []).length;
    bkStat("ret", `${ret.daily ?? 7} · ${ret.weekly ?? 4} · ${ret.monthly ?? 3}`,
      "daily · weekly · monthly" + (pinned ? ` · ${pinned} pinned` : ""), "teal");
    ["daily", "weekly", "monthly"].forEach((k) => {
      const el = document.getElementById("bk-ret-" + k);
      if (el && ret[k] != null) el.textContent = ret[k];
    });
    if (els.bkRetPinned) {
      els.bkRetPinned.innerHTML = pinned
        ? `<b>Pinned:</b> ${(d.pinned || []).map((n) => `<span class="mono">${esc(n)}</span>`).join(", ")}`
        : `<span class="muted">Nothing pinned. Use the pin button in the list to keep a backup forever.</span>`;
    }

    const u = d.usb || {};
    const lc = u.last_copy;
    const le = u.last_error;
    const usbFailed = le && (!lc || le.time > lc.time);
    bkStat("usb", u.present ? "Attached" : "No stick",
      usbFailed ? "last copy failed" : lc ? `copied ${formatRelative(lc.time)}` : "never copied",
      usbFailed ? "red" : u.present ? "green" : lc ? "purple" : "amber");

    const e = d.encryption || {};
    bkStat("enc", e.enabled ? "On" : (!e.available ? "N/A" : "Off"),
      e.enabled ? "downloads & USB copies" : (!e.available ? "gpg not installed" : "copies not encrypted"),
      e.enabled ? "green" : "amber");
  }

  // ---- Unified list: system backups, sanitized exports, uploads, USB copies ----
  const BK_TYPES = { system: "System", sanitized: "Sanitized", uploaded: "Uploaded", usb: "USB" };
  let bkListFilter = "all";
  let bkUsbCheckCache = null;

  function bkKindOf(name) {
    return /^sanitized-/.test(name) ? "sanitized" : /^uploaded-/.test(name) ? "uploaded" : "system";
  }

  function bkAllRows(d) {
    const sys = (d.backups || []).map((b) => Object.assign({}, b, { kind: "system" }));
    const others = (d.others || []).map((b) => Object.assign({}, b, { kind: bkKindOf(b.name) }));
    let usb = [];
    if (bkUsbCheckCache) {
      usb = (bkUsbCheckCache.files || []).map((f) => ({ name: f.name, size: f.size, time: f.time, kind: "usb", integrity: f.status }));
    } else if (d.usb && d.usb.last_copy && d.usb.last_copy.file) {
      const lc = d.usb.last_copy;
      const src = sys.find((b) => b.name === lc.archive);
      usb = [{ name: lc.file, size: src ? src.size : null, time: lc.time, kind: "usb", integrity: "verified", checked: lc.time }];
    }
    return sys.concat(others, usb).sort((a, b) => (b.time || 0) - (a.time || 0));
  }

  const bkPh = () => `<span class="act-btn bk-ph" aria-hidden="true"></span>`;

  function bkRowActions(b, enc) {
    if (b.kind === "usb") return `<span class="muted bk-on-stick">On the USB stick</span>`;
    const n = `data-name="${esc(b.name)}"`;
    const sys = b.kind === "system";
    return [
      actBtn("download", enc && b.kind !== "sanitized" ? "Download (encrypted .gpg)" : "Download", n, "bk-sys-dl"),
      b.kind === "sanitized" ? bkPh() : actBtn("browse", "Browse and restore files", n, "bk-sys-browse"),
      actBtn("verify", "Verify checksums (SHA256SUMS)", n, "bk-sys-verify"),
      sys ? actBtn("pin", b.pinned ? "Unpin (retention may prune it again)" : "Pin (never pruned by retention)",
        `${n} aria-pressed="${b.pinned ? "true" : "false"}"`, "bk-sys-pin" + (b.pinned ? " is-on" : "")) : bkPh(),
      sys ? actBtn("export", "Export sanitized copy (secrets removed)", n, "bk-sys-san") : bkPh(),
      actBtn("delete", "Delete", n, "bk-sys-del"),
    ].join("");
  }

  function renderBkFilterChips(rows) {
    if (!els.bkListFilter) return;
    const counts = { all: rows.length };
    rows.forEach((r) => { counts[r.kind] = (counts[r.kind] || 0) + 1; });
    if (bkListFilter !== "all" && !counts[bkListFilter]) bkListFilter = "all";
    els.bkListFilter.innerHTML = ["all", "system", "sanitized", "uploaded", "usb"].map((k) => {
      const n = counts[k] || 0;
      const on = bkListFilter === k;
      return `<button type="button" class="fw-chip${on ? " active" : ""}${!n ? " is-empty" : ""}" data-bk-filter="${k}" aria-pressed="${on}"` +
        `${!n && k !== "all" ? " disabled" : ""}>${k === "all" ? "All" : BK_TYPES[k]} <span class="fw-chip-n">${n}</span></button>`;
    }).join("");
  }

  function renderSystemBackups(d) {
    bkLastStatus = d;
    if (d.schedule) renderBkSettings(d);
    renderBkStats(d);
    renderBkPickers(d);
    const enc = !!(d.encryption && d.encryption.enabled);
    const rows = bkAllRows(d);
    renderBkFilterChips(rows);
    const latest = (d.backups || []).reduce((m, b) => Math.max(m, b.time || 0), 0);
    const shown = rows.filter((b) => bkListFilter === "all" || b.kind === bkListFilter);
    els.bkSysBody.innerHTML = shown.map((b) => {
      const age = b.time ? formatRelative(b.time) : "";
      const marks = (b.kind === "system" && b.time === latest ? ' <span class="bk-mark bk-latest">Latest</span>' : "") +
        (b.pinned ? ' <span class="bk-mark bk-pinned">Pinned</span>' : "");
      return `
      <tr data-kind="${b.kind}">
        <td class="bk-name-cell"><span class="bk-type bk-type-${b.kind}">${BK_TYPES[b.kind]}</span><span class="mono bk-backup-name">${esc(b.name)}</span>${marks}</td>
        <td class="bk-size-cell">${b.size != null ? formatBytes(b.size) : "—"}</td>
        <td class="bk-created"><span>${b.time ? esc(new Date(b.time * 1000).toLocaleString()) : "—"}</span>${age ? `<span class="bk-age">${esc(age)}</span>` : ""}</td>
        <td class="bk-integ-cell">${bkIntegBadge(b.integrity, b.checked)}</td>
        <td class="td-right"><div class="bk-acts">${bkRowActions(b, enc)}</div></td>
      </tr>`;
    }).join("") || `<tr><td colspan="5" class="muted bk-empty">No backups yet — create one above.</td></tr>`;

    if (els.bkSysCount) {
      const sys = d.backups || [];
      const total = sys.reduce((s, b) => s + (b.size || 0), 0);
      els.bkSysCount.textContent = sys.length
        ? `${sys.length} system backup${sys.length === 1 ? "" : "s"} · ${formatBytes(total)} on this router`
        : "No system backups on this router yet";
    }
  }

  function bkFillSelect(sel, names, empty) {
    if (!sel) return;
    const cur = sel.value;
    sel.innerHTML = names.length
      ? names.map((b) => `<option value="${esc(b.name)}">${esc(b.name)} · ${esc(formatRelative(b.time))}</option>`).join("")
      : `<option value="">${esc(empty)}</option>`;
    if (cur && names.some((b) => b.name === cur)) sel.value = cur;
    sel.disabled = !names.length;
  }

  function renderBkPickers(d) {
    const sys = (d.backups || []).slice().sort((a, b) => (b.time || 0) - (a.time || 0));
    const ups = (d.others || []).filter((b) => bkKindOf(b.name) === "uploaded");
    bkFillSelect(els.bkBrowsePick, sys.concat(ups), "No backups yet");
    bkFillSelect(els.bkSanPick, sys, "No system backups yet");
    if (els.bkBrowseGo) els.bkBrowseGo.disabled = !els.bkBrowsePick.value;
    if (els.bkSanGo && !els.bkSanGo.dataset.busy) els.bkSanGo.disabled = !els.bkSanPick.value;
  }

  // ---- Item selection: presets + collapsible groups ----
  const BK_GROUPS = [
    { id: "network", label: "Network", hint: "Interfaces, DHCP, DNS, WireGuard",
      arcs: ["etc/netplan", "etc/systemd/network", "etc/networkd-dispatcher", "etc/kea", "var/lib/kea", "etc/unbound",
        "etc/systemd/resolved.conf", "etc/radvd.conf", "etc/wireguard", "etc/hosts", "etc/hostname"] },
    { id: "security", label: "Security", hint: "Firewall, CrowdSec, IDS, SSH, TLS",
      arcs: ["etc/ufw", "etc/default/ufw", "etc/nftables.conf", "etc/crowdsec", "etc/suricata", "etc/opencanaryd",
        "etc/ssh", "etc/letsencrypt", "etc/hosts.allow", "etc/hosts.deny", "etc/sudoers.d"] },
    { id: "services", label: "Services", hint: "nginx, tunnels, units, cron, time",
      arcs: ["etc/nginx", "etc/cloudflared", "etc/systemd/system", "etc/cron.d", "etc/chrony"] },
    { id: "dashboard", label: "Dashboard", hint: "TuxWall config, files and state",
      arcs: ["etc/tuxwall", "var/www/html", "var/lib/tuxwall"] },
    { id: "system", label: "System", hint: "Kernel, packages, scripts, mounts",
      arcs: ["etc/sysctl.d", "etc/modules-load.d", "etc/fstab", "etc/apt/sources.list", "etc/apt/sources.list.d",
        "usr/local/bin", "usr/local/sbin"] },
  ];
  const bkOpenGroups = new Set();
  let bkSysItemsCache = [];

  function bkGroupOf(arc) {
    const g = BK_GROUPS.find((x) => x.arcs.includes(arc));
    return g ? g.id : "system";
  }

  const BK_CHEVRON = `<svg class="bk-chev" viewBox="0 0 24 24" aria-hidden="true"><path d="m6 9 6 6 6-6"/></svg>`;

  function renderSystemBackupItems(items) {
    const prev = new Map(Array.from(els.bkSysItems.querySelectorAll(".bk-item-chk"))
      .map((c) => [c.dataset.arc, c.checked]));
    bkSysItemsCache = items || [];
    if (!bkSysItemsCache.length) {
      els.bkSysItems.innerHTML = `<p class="muted bk-text">No config items available.</p>`;
      renderBkPresets();
      updateBackupSelection();
      return;
    }
    els.bkSysItems.innerHTML = BK_GROUPS.map((g) => {
      const its = bkSysItemsCache.filter((it) => bkGroupOf(it.arc) === g.id);
      if (!its.length) return "";
      const open = bkOpenGroups.has(g.id);
      return `
      <div class="bk-group${open ? " is-open" : ""}" data-group="${g.id}">
        <div class="bk-group-head">
          <label class="bk-group-check"><input type="checkbox" class="tw-check bk-group-chk" data-group="${g.id}"><span class="bk-group-name">${esc(g.label)}</span></label>
          <button type="button" class="bk-group-toggle" aria-expanded="${open}" aria-controls="bk-grp-${g.id}" aria-label="${esc(g.label)}: show the ${its.length} items">
            <span class="bk-group-hint">${esc(g.hint)}</span>
            <span class="bk-group-meta" data-meta="${g.id}"></span>${BK_CHEVRON}
          </button>
        </div>
        <div class="bk-group-body" id="bk-grp-${g.id}"${open ? "" : " hidden"}>
          ${its.map((it) => {
            const on = it.exists && (prev.has(it.arc) ? prev.get(it.arc) : true);
            return `<label class="bk-item${it.exists ? "" : " is-missing"}">
              <input type="checkbox" class="tw-check bk-item-chk" data-arc="${esc(it.arc)}"${on ? " checked" : ""}${it.exists ? "" : " disabled"}>
              <span class="bk-item-label"><span>${esc(it.label)}</span><span class="muted mono">${esc(it.arc)}</span></span>
              <span class="muted bk-item-size">${it.exists ? formatBytes(it.size) : "not present"}</span>
            </label>`;
          }).join("")}
        </div>
      </div>`;
    }).join("");
    renderBkPresets();
    updateBackupSelection();
  }

  function renderBkPresets() {
    if (!els.bkPresets) return;
    const chips = [["all", "All"]].concat(BK_GROUPS.map((g) => [g.id, g.label]), [["none", "None"]]);
    els.bkPresets.innerHTML = chips.map(([k, l]) =>
      `<button type="button" class="fw-chip" data-bk-preset="${k}" aria-pressed="false">${esc(l)}</button>`).join("");
  }

  function bkApplyPreset(key) {
    els.bkSysItems.querySelectorAll(".bk-item-chk:not(:disabled)").forEach((c) => {
      c.checked = key === "all" || (key !== "none" && bkGroupOf(c.dataset.arc) === key);
    });
    updateBackupSelection();
  }

  function selectedSystemBackupItems() {
    return Array.from(els.bkSysItems.querySelectorAll(".bk-item-chk:checked"))
      .map((c) => c.dataset.arc);
  }

  function updateBackupSelection() {
    const boxes = Array.from(els.bkSysItems.querySelectorAll(".bk-item-chk:not(:disabled)"));
    const checked = boxes.filter((c) => c.checked);
    const sizeOf = (list) => list.reduce((s, c) => {
      const item = bkSysItemsCache.find((it) => it.arc === c.dataset.arc);
      return s + ((item && item.size) || 0);
    }, 0);
    if (els.bkSysSel) {
      els.bkSysSel.textContent = !boxes.length
        ? ""
        : checked.length
          ? `${checked.length} of ${boxes.length} selected · ${formatBytes(sizeOf(checked))}`
          : `None of ${boxes.length} selected`;
    }
    BK_GROUPS.forEach((g) => {
      const mine = boxes.filter((c) => bkGroupOf(c.dataset.arc) === g.id);
      const on = mine.filter((c) => c.checked);
      const gc = els.bkSysItems.querySelector(`.bk-group-chk[data-group="${g.id}"]`);
      if (gc) {
        gc.checked = mine.length > 0 && on.length === mine.length;
        gc.indeterminate = on.length > 0 && on.length < mine.length;
        gc.disabled = !mine.length;
      }
      const meta = els.bkSysItems.querySelector(`[data-meta="${g.id}"]`);
      if (meta) meta.textContent = `${on.length}/${mine.length} · ${formatBytes(sizeOf(on))}`;
    });
    if (els.bkPresets) {
      const sel = new Set(checked.map((c) => c.dataset.arc));
      els.bkPresets.querySelectorAll("[data-bk-preset]").forEach((chip) => {
        const k = chip.dataset.bkPreset;
        const want = boxes.filter((c) => k === "all" || (k !== "none" && bkGroupOf(c.dataset.arc) === k));
        const match = boxes.length > 0 && want.length === sel.size && want.every((c) => sel.has(c.dataset.arc));
        chip.classList.toggle("active", match);
        chip.setAttribute("aria-pressed", match ? "true" : "false");
      });
    }
    if (els.bkSysCreate && !(bkLastStatus && bkLastStatus.running)) els.bkSysCreate.disabled = !checked.length;
  }

  async function refreshSystemBackupItems() {
    try {
      const data = await fetchJSON("/api/backups/system/items");
      renderSystemBackupItems(data.items);
    } catch (err) {
      els.bkSysItems.innerHTML = `<p class="bk-text bk-msg-err">Could not load config items: ${esc(err.message)}</p>`;
    }
  }

  function filterSystemBackupFiles() {
    const query = (els.bkSysFilesSearch.value || "").trim().toLowerCase();
    const rows = Array.from(els.bkSysFiles.querySelectorAll("tr"));
    let shown = 0;
    rows.forEach((row) => {
      if (row.dataset.search == null) row.dataset.search = row.textContent.toLowerCase();
      const hit = !query || row.dataset.search.includes(query);
      row.hidden = !hit;
      if (hit) shown += 1;
    });
    if (els.bkSysFilesCount) {
      els.bkSysFilesCount.textContent = query
        ? `${shown} of ${rows.length} files`
        : `${rows.length} file${rows.length === 1 ? "" : "s"}`;
    }
    if (els.bkSysFilesEmpty) els.bkSysFilesEmpty.hidden = !(query && rows.length && !shown);
    updateBkMulti();
  }

  function revealBackupContents() {
    const header = document.querySelector("header.topbar");
    const offset = header ? header.getBoundingClientRect().height : 64;
    const r = els.bkSysContents.getBoundingClientRect();
    if (r.top < offset + 12 || r.top > window.innerHeight - 160) {
      els.bkSysContents.scrollIntoView({ behavior: bkSmooth(), block: "start" });
    }
  }

  let bkContents = null;

  // "Select all": the files the filter shows, only the chosen service's when one is picked
  function bkPickable() {
    const svc = els.bkSysSvc ? els.bkSysSvc.value : "";
    return Array.from(els.bkSysFiles.querySelectorAll(".bk-file-chk"))
      .filter((c) => !c.closest("tr").hidden && (!svc || c.dataset.svc === svc));
  }

  function updateBkMulti() {
    const all = els.bkSysFiles.querySelectorAll(".bk-file-chk");
    const n = Array.from(all).filter((c) => c.checked).length;
    els.bkSysMulti.disabled = !n;
    // restore always goes through the preview (what changes) and a confirm
    els.bkSysMulti.textContent = n ? `Restore ${n} selected` : "Restore selected";
    els.bkSysPickNone.disabled = !n;
    if (els.bkSysPickAll) {
      const want = bkPickable();
      els.bkSysPickAll.disabled = !want.length || (n === want.length && want.every((c) => c.checked));
    }
  }

  function bkRestoreBtn(f, name) {
    const fw = f.kind === "firewall";
    const title = fw ? "Import as firewall snapshot (preview first)"
      : "Restore this file: shows exactly what changes before anything is written";
    if (f.kind === "info") return "";
    return `<button class="btn btn-sm btn-act bk-file-rst" type="button" title="${esc(title)}" aria-label="${esc(title)}" ` +
      `data-name="${esc(name)}" data-file="${esc(f.name)}">${ICONS.backup}<span>${fw ? "Import" : "Restore"}</span></button>`;
  }

  function renderSystemBackupContents(data) {
    bkContents = data;
    els.bkSysContentsTitle.textContent = data.backup;
    els.bkSysSvc.innerHTML = `<option value="">Select a service's files…</option>` +
      (data.services || []).map((g) => `<option value="${esc(g.service)}">${esc(g.service)} — ` +
        `${g.files} file${g.files === 1 ? "" : "s"}${g.firewall ? `, ${g.firewall} firewall` : ""}</option>`).join("");
    els.bkSysIntegrity.innerHTML = data.integrity
      ? `Checksums ${bkIntegBadge(data.integrity)}${data.integrity === "damaged" ? ` <span class="bk-msg-err">${esc(data.integrity_summary || "")}</span>` : ""}`
      : "";
    els.bkSysFiles.innerHTML = (data.files || []).map((f) => `
      <tr>
        <td class="mono bk-file-cell">${f.kind === "info" ? `<span class="bk-file-pick bk-file-info">${esc(f.name)}</span>`
          : `<label class="bk-file-pick"><input type="checkbox" class="tw-check bk-file-chk" data-file="${esc(f.name)}" data-svc="${esc(f.service || "")}" aria-label="Select ${esc(f.name)}"><span>${esc(f.name)}</span></label>`}</td>
        <td>${formatBytes(f.size)}</td>
        <td class="muted">${esc(f.service || "—")}</td>
        <td class="td-right"><div class="bk-acts">
          ${bkRestoreBtn(f, data.backup)}
          ${actBtn("download", "Download this file", `data-name="${esc(data.backup)}" data-file="${esc(f.name)}"`, "bk-file-dl")}
        </div></td>
      </tr>`).join("") || `<tr><td colspan="4" class="muted bk-empty">No files.</td></tr>`;
    els.bkSysContents.hidden = false;
    if (els.bkBrowseEmpty) els.bkBrowseEmpty.hidden = true;
    if (els.bkBrowsePick && Array.from(els.bkBrowsePick.options).some((o) => o.value === data.backup)) els.bkBrowsePick.value = data.backup;
    hideBkPreview();
    updateBkMulti();
    if (els.bkSysFilesSearch) els.bkSysFilesSearch.value = "";
    filterSystemBackupFiles();
    requestAnimationFrame(revealBackupContents);
  }

  function bkGoTab(pane) {
    const tab = document.querySelector(`#bk-subtabs .fw-subtab[data-bk-pane="${pane}"]`);
    if (!tab || tab.classList.contains("active")) return;
    setBkTab(pane);
    syncSubtabState();
    // twGo keeps the #backups/<pane> deep link and Back button in step
    if (window.twGo) window.twGo("backups", pane, { push: true });
  }

  async function browseSystemBackup(name) {
    bkGoTab("restore");
    bkMsgCard = els.bkBrowseCard;
    try {
      const data = await fetchJSON("/api/backups/system/contents?name=" + encodeURIComponent(name));
      renderSystemBackupContents(data);
      setBkSysMsg("");
    } catch (err) {
      setBkSysMsg("Browse: " + err.message, true, els.bkBrowseCard);
    }
  }

  function renderBkLastError(d) {
    const box = els.bkSysLastErr;
    if (!box) return;
    const lr = d && d.last_run;
    if (!d || d.running || !lr || lr.ok !== false) {
      box.hidden = true;
      box.innerHTML = "";
      return;
    }
    const when = lr.finished ? new Date(lr.finished * 1000).toLocaleString() : "";
    const tail = (lr.stderr_tail || "").trim();
    box.innerHTML =
      `<b>Last backup failed</b>${when ? ` <span class="muted">(${esc(when)}${lr.who ? ", " + esc(lr.who) : ""})</span>` : ""}: ` +
      `${esc(lr.error || "unknown error")}. An incident stays open until the next successful backup.` +
      (tail ? `<details><summary>Script output (last lines)</summary><pre>${esc(tail)}</pre></details>` : "");
    box.hidden = false;
  }

  async function refreshSystemBackups() {
    try {
      const data = await fetchJSON("/api/backups/system");
      renderSystemBackups(data);
      renderBkLastError(data);
      if (data.running) {
        bkShowProgress(data);
        if (!bkSysPollTimer) bkSysPollTimer = setTimeout(pollSystemBackup, 600);
      }
      const pane = bkActivePane();
      if (pane && pane.dataset.bkPane === "settings") loadBkAudit();
      return data;
    } catch (err) {
      setBkSysMsg("System backups: " + err.message, true);
      return null;
    }
  }

  let bkSysPollTimer = null;

  function bkShowProgress(data) {
    const pct = data.pct || 0;
    els.bkSysProgress.hidden = false;
    els.bkSysBar.style.width = pct + "%";
    if (els.bkSysPbar) els.bkSysPbar.setAttribute("aria-valuenow", String(pct));
    els.bkSysStatus.textContent = `${pct}% — ${data.step || "Running…"}`;
    els.bkSysCreate.disabled = true;
  }

  async function pollSystemBackup() {
    bkSysPollTimer = null;
    try {
      const data = await refreshSystemBackups();
      if (!data) return;
      if (data.running) {
        bkShowProgress(data);
        if (!bkSysPollTimer) bkSysPollTimer = setTimeout(pollSystemBackup, 600);
      } else {
        const was = !els.bkSysProgress.hidden;
        els.bkSysProgress.hidden = true;
        if (bkSysPollTimer) { clearTimeout(bkSysPollTimer); bkSysPollTimer = null; }
        updateBackupSelection();
        if (was) {
          if (data.error) setBkSysMsg("Backup failed: " + data.error, true, els.bkCreateCard);
          else if (data.result) setBkSysMsg(`Backup created: ${data.result}. Download it or copy it to USB to keep one off this machine.`, false, els.bkCreateCard);
        }
      }
    } catch (err) {
      els.bkSysProgress.hidden = true;
      updateBackupSelection();
      setBkSysMsg("Backup status: " + err.message, true, els.bkCreateCard);
    }
  }

  async function downloadSystemBackup(name) {
    const res = await fetch("/api/backups/system/download?name=" + encodeURIComponent(name), { cache: "no-store" });
    if (!res.ok) {
      let msg = "Download failed";
      try { msg = (await res.json()).error || msg; } catch (_) { /* not JSON */ }
      throw new Error(msg);
    }
    const m = (res.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/);
    const fname = m ? m[1] : name;
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = fname;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    return fname;
  }

  function bkUsbFilesHtml(r) {
    const rows = (r.files || []).map((f) => `<tr><td class="mono">${esc(f.name)}</td><td>${formatBytes(f.size)}</td>` +
      `<td>${esc(bkWhen(f.time))}</td><td>${bkIntegBadge(f.status)}</td></tr>`).join("");
    return `<table><thead><tr><th>On the stick (${esc(String(r.copies))})</th><th>Size</th><th>Copied</th><th>Check</th></tr></thead>` +
      `<tbody>${rows || '<tr><td colspan="4" class="muted">No TuxWall copies on this stick yet.</td></tr>'}</tbody></table>`;
  }

  // ---- Audit view (Settings tab) ----
  const BK_AUDIT_LABELS = {
    "backup-start": "Backup started", "backup-finish": "Backup finished", "restore-file": "File restored",
    "restore-files": "Files restored", "service-action": "Service action", "delete": "Deleted", "pin": "Pinned",
    "unpin": "Unpinned", "upload": "Uploaded", "sanitize": "Sanitized export", "settings": "Settings saved",
    "encryption-set": "Passphrase set", "encryption-remove": "Encryption removed", "usb-copy": "USB copy",
    "usb-check": "USB check", "verify": "Verified", "import-firewall": "Firewall import", "prune": "Pruned",
  };
  const BK_AUDIT_SKIP = new Set(["action", "client", "time", "ts", "who", "ok", "batch", "run", "sha256"]);

  function bkAuditDetail(e) {
    return Object.keys(e).filter((k) => !BK_AUDIT_SKIP.has(k) && e[k] !== null && e[k] !== "" && e[k] !== false).map((k) => {
      if (e[k] === true) return esc(k.replace(/_/g, " "));
      const v = e[k];
      if (k === "archive" || k === "member" || k === "file" || k === "unit") return `<span class="mono">${esc(String(v))}</span>`;
      if (k === "error") return `<span class="bk-msg-err">${esc(String(v))}</span>`;
      if (k === "bytes" || k === "size") return esc(formatBytes(v));
      const val = typeof v === "object" ? (Array.isArray(v) ? v.join(", ") : JSON.stringify(v)) : String(v);
      return `${esc(k.replace(/_/g, " "))} ${esc(val)}`;
    }).join(" · ");
  }

  async function loadBkAudit() {
    if (!els.bkAuditBody) return;
    try {
      const r = await fetchJSON("/api/backups/system/audit");
      const list = (r.entries || []).slice().sort((a, b) => (b.ts || 0) - (a.ts || 0)).slice(0, 60);
      els.bkAuditBody.innerHTML = list.map((e) => `<tr${e.ok === false ? ' class="bk-audit-fail"' : ""}>` +
        `<td class="bk-audit-when"><span>${esc(bkWhen(e.ts))}</span><span class="bk-age">${esc(formatRelative(e.ts))}</span></td>` +
        `<td><span class="bk-audit-act">${esc(BK_AUDIT_LABELS[e.action] || e.action || "?")}</span>${e.ok === false ? ' <span class="bk-integ bk-integ-err">failed</span>' : ""}</td>` +
        `<td class="bk-audit-detail">${bkAuditDetail(e) || '<span class="muted">—</span>'}</td>` +
        `<td>${esc(e.who || (e.trigger === "scheduled" ? "scheduler" : "system"))}</td></tr>`).join("") ||
        `<tr><td colspan="4" class="muted bk-empty">No backup activity recorded yet.</td></tr>`;
    } catch (err) {
      els.bkAuditBody.innerHTML = `<tr><td colspan="4" class="bk-msg-err bk-empty">Could not load the activity log: ${esc(err.message)}</td></tr>`;
    }
  }

  function setBkTab(pane) {
    document.querySelectorAll("#bk-subtabs .fw-subtab").forEach((b) =>
      b.classList.toggle("active", b.dataset.bkPane === pane));
    document.querySelectorAll("#view-backups .fw-pane[data-bk-pane]").forEach((p) => {
      p.hidden = p.dataset.bkPane !== pane;
    });
    if (pane === "settings") loadBkAudit();
  }

  const bkBusy = (btn, on, label) => {
    if (on) {
      btn.dataset.busy = "1"; btn.dataset.label = btn.textContent; btn.textContent = label; btn.disabled = true;
    } else {
      delete btn.dataset.busy; btn.textContent = btn.dataset.label || btn.textContent; btn.disabled = false;
    }
  };

  async function bkSanitize(name, btn) {
    if (!(await window.twConfirm(`Create a sanitized export of "${name}"?\n\n` +
      "Only config files go in (no dashboard code, DHCP leases or binaries). Private keys, tokens, " +
      "passwords, API keys, webhook URLs and plugin secrets are removed or redacted, and the export is " +
      "re-scanned before it is written. The export downloads automatically and a copy stays on this server."))) return;
    try {
      if (btn && btn.classList.contains("btn")) bkBusy(btn, true, "Exporting…");
      else if (btn) btn.disabled = true;
      const res = await postJSON("/api/backups/system/sanitize", { name });
      if (!res.ok || !res.name) throw new Error(res.error || "sanitize failed");
      await downloadSystemBackup(res.name);
      setBkSysMsg(
        `Sanitized export ${res.name} downloaded — ` +
        `${(res.dropped || []).length} secret file(s) dropped, ${res.redacted || 0} key(s) redacted. ` +
        "Check SANITIZED.txt inside before sharing.", false);
      await refreshSystemBackups();
    } catch (err) {
      setBkSysMsg("Sanitize: " + err.message, true);
    } finally {
      if (btn && btn.classList.contains("btn")) bkBusy(btn, false);
      else if (btn) btn.disabled = false;
    }
  }

  function bindBackupSettings() {
    const ask = window.twConfirm;
    els.bkSched.addEventListener("input", () => { bkSchedDirty = true; syncBkSchedForm(); });
    els.bkSched.addEventListener("change", () => { bkSchedDirty = true; syncBkSchedForm(); });
    els.bkStaleDays.addEventListener("input", () => { bkStaleDirty = true; });
    els.bkSettingsSave.addEventListener("click", async () => {
      if (!els.bkSchedTime.value) { setBkSysMsg("Enter a time for the automatic backup.", true); els.bkSchedTime.focus(); return; }
      const body = {
        schedule: {
          enabled: els.bkSchedOn.checked, freq: els.bkSchedFreq.value,
          weekday: Number(els.bkSchedWd.value), time: els.bkSchedTime.value,
        },
        usb_after: els.bkUsbAfter.checked,
      };
      try {
        els.bkSettingsSave.disabled = true;
        const r = await bkApi("/api/backups/system/settings", body);
        bkSchedDirty = false;
        const desc = (r.schedule && r.schedule.describe) || "";
        setBkSysMsg(`Schedule saved — ${desc === "off" ? "automatic backups are off" : "automatic backups " + desc}` +
          `${r.usb_after ? ", copied to USB afterwards" : ""}.`, false);
        await refreshSystemBackups();
      } catch (err) {
        setBkSysMsg("Schedule: " + err.message, true);
      } finally {
        els.bkSettingsSave.disabled = false;
      }
    });
    els.bkStaleSave.addEventListener("click", async () => {
      const days = Number(els.bkStaleDays.value);
      if (!Number.isInteger(days) || days < 1 || days > 90) {
        setBkSysMsg("The age warning must be a whole number of days between 1 and 90.", true);
        els.bkStaleDays.focus();
        return;
      }
      try {
        els.bkStaleSave.disabled = true;
        const r = await bkApi("/api/backups/system/settings", { stale_days: days });
        bkStaleDirty = false;
        setBkSysMsg(`Saved — a backup older than ${r.stale_days} days is flagged in the sidebar, the Overview and incidents.`, false);
        await refreshSystemBackups();
      } catch (err) {
        setBkSysMsg("Age warning: " + err.message, true);
      } finally {
        els.bkStaleSave.disabled = false;
      }
    });

    els.bkEncSet.addEventListener("click", async () => {
      const pw = els.bkEncPw.value;
      if (pw.length < 10) { setBkSysMsg("Use a passphrase of at least 10 characters.", true); els.bkEncPw.focus(); return; }
      if (pw !== els.bkEncPw2.value) { setBkSysMsg("The two passphrases do not match.", true); els.bkEncPw2.focus(); return; }
      const changing = !els.bkEncRemove.hidden;
      if (!(await ask((changing ? "Change the backup passphrase?" : "Encrypt downloads and USB copies with this passphrase?") +
        "\n\nStore it in your password manager now: it is never shown again, and encrypted copies cannot be restored without it." +
        (changing ? " Copies made before keep the OLD passphrase." : "")))) return;
      try {
        els.bkEncSet.disabled = true;
        await bkApi("/api/backups/system/encryption", { action: "set", passphrase: pw });
        els.bkEncPw.value = "";
        els.bkEncPw2.value = "";
        setBkSysMsg(changing ? "Passphrase changed." : "Encryption on: downloads and USB copies are now encrypted.", false);
        await refreshSystemBackups();
      } catch (err) {
        setBkSysMsg("Encryption: " + err.message, true);
      } finally {
        els.bkEncSet.disabled = false;
      }
    });
    els.bkEncRemove.addEventListener("click", async () => {
      if (!(await ask("Remove encryption?\n\nFuture downloads and USB copies will NOT be encrypted. Copies already encrypted still need the old passphrase."))) return;
      try {
        await bkApi("/api/backups/system/encryption", { action: "remove" });
        setBkSysMsg("Encryption removed.", false);
        await refreshSystemBackups();
      } catch (err) {
        setBkSysMsg("Encryption: " + err.message, true);
      }
    });

    els.bkUsbCopy.addEventListener("click", async () => {
      try {
        bkBusy(els.bkUsbCopy, true, "Copying…");
        const r = await bkApi("/api/backups/system/usb-copy", {});
        bkUsbCheckCache = null;
        setBkSysMsg(r.skipped
          ? `${r.file} was already on the stick (re-verified). The stick is unmounted — you can unplug it.`
          : `Copied ${r.file}${r.encrypted ? " (encrypted)" : ""} to the stick and verified it (sha256). The stick is unmounted — you can unplug it.`, false);
      } catch (err) {
        setBkSysMsg("USB copy: " + err.message, true);
      } finally {
        bkBusy(els.bkUsbCopy, false);
        await refreshSystemBackups();
      }
    });
    els.bkUsbCheck.addEventListener("click", async () => {
      try {
        bkBusy(els.bkUsbCheck, true, "Checking…");
        const r = await bkApi("/api/backups/system/usb-check", {});
        bkUsbCheckCache = r;
        els.bkUsbFiles.innerHTML = bkUsbFilesHtml(r);
        els.bkUsbFiles.hidden = false;
        setBkSysMsg(`Stick checked: ${r.copies} cop${r.copies === 1 ? "y" : "ies"}` + (r.damaged ? `, ${r.damaged} DAMAGED` : ", all verified") +
          `, ${formatBytes(r.free)} free.`, !!r.damaged);
      } catch (err) {
        setBkSysMsg("USB check: " + err.message, true);
      } finally {
        bkBusy(els.bkUsbCheck, false);
        await refreshSystemBackups();
      }
    });
  }

  function bindSystemBackups() {
    bindBackupSettings();

    const view = document.getElementById("view-backups");
    const track = (e) => {
      const card = e.target.closest && e.target.closest(".bk-card");
      if (card) bkMsgCard = card;
    };
    view.addEventListener("pointerdown", track, true);
    view.addEventListener("focusin", track, true);

    document.querySelectorAll("#bk-subtabs .fw-subtab").forEach((btn) => {
      btn.addEventListener("click", () => setBkTab(btn.dataset.bkPane));
    });

    els.bkPresets.addEventListener("click", (e) => {
      const chip = e.target.closest("[data-bk-preset]");
      if (chip) bkApplyPreset(chip.dataset.bkPreset);
    });
    els.bkSysItems.addEventListener("change", (e) => {
      const gc = e.target.closest(".bk-group-chk");
      if (gc) {
        els.bkSysItems.querySelectorAll(".bk-item-chk:not(:disabled)").forEach((c) => {
          if (bkGroupOf(c.dataset.arc) === gc.dataset.group) c.checked = gc.checked;
        });
      }
      updateBackupSelection();
    });
    els.bkSysItems.addEventListener("click", (e) => {
      const t = e.target.closest(".bk-group-toggle");
      if (!t) return;
      const group = t.closest(".bk-group");
      const body = group.querySelector(".bk-group-body");
      const open = body.hidden;
      body.hidden = !open;
      group.classList.toggle("is-open", open);
      t.setAttribute("aria-expanded", open ? "true" : "false");
      if (open) bkOpenGroups.add(group.dataset.group); else bkOpenGroups.delete(group.dataset.group);
    });

    els.bkSysCreate.addEventListener("click", async () => {
      const include = selectedSystemBackupItems();
      if (!include.length) {
        setBkSysMsg("Select at least one item to back up.", true, els.bkCreateCard);
        return;
      }
      try {
        els.bkSysCreate.disabled = true;
        await postJSON("/api/backups/system/create", { include });
        setBkSysMsg("");
        bkShowProgress({ pct: 0, step: "Starting…" });
        await pollSystemBackup();
      } catch (err) {
        updateBackupSelection();
        setBkSysMsg(err.message, true, els.bkCreateCard);
      }
    });

    els.bkListFilter.addEventListener("click", (e) => {
      const chip = e.target.closest("[data-bk-filter]");
      if (!chip || chip.disabled) return;
      bkListFilter = chip.dataset.bkFilter;
      if (bkLastStatus) renderSystemBackups(bkLastStatus);
    });

    els.bkSysUpload.addEventListener("click", async () => {
      const file = els.bkSysFile.files && els.bkSysFile.files[0];
      if (!file) {
        setBkSysMsg("Choose a .tar.gz system backup file first.", true);
        return;
      }
      try {
        bkBusy(els.bkSysUpload, true, "Uploading…");
        setBkSysMsg("");
        const buf = await file.arrayBuffer();
        const data = await uploadSystemBackupExamine(buf, els.bkSysUploadPw.value);
        els.bkSysFile.value = "";
        els.bkSysUploadPw.value = "";
        bkBusy(els.bkSysUpload, false);
        updateBackupFileHint();
        await refreshSystemBackups();
        renderSystemBackupContents({ backup: data.name, files: data.files, services: data.services, integrity: data.integrity });
        setBkSysMsg(
          `Examined "${data.name}"${data.encrypted ? " (decrypted)" : ""} — ${(data.files || []).length} file(s) listed below, ` +
          `checksums ${data.integrity === "verified" ? "verified" : "not available (older backup)"}. ` +
          "Each restore shows a preview first; the current file is copied to the pre-restore folder.", false, els.bkUploadCard);
      } catch (err) {
        if (els.bkSysUpload.dataset.busy) bkBusy(els.bkSysUpload, false);
        updateBackupFileHint();
        setBkSysMsg("Upload: " + err.message, true, els.bkUploadCard);
        if (err.data && err.data.need_passphrase) els.bkSysUploadPw.focus();
      }
    });

    els.bkSysFile.addEventListener("change", updateBackupFileHint);
    els.bkSysFilesSearch.addEventListener("input", filterSystemBackupFiles);
    els.bkSysMsg.addEventListener("click", (e) => {
      if (e.target.closest(".bk-msg-x")) setBkSysMsg("");
    });

    els.bkBrowsePick.addEventListener("change", () => { els.bkBrowseGo.disabled = !els.bkBrowsePick.value; });
    els.bkBrowseGo.addEventListener("click", () => {
      if (els.bkBrowsePick.value) browseSystemBackup(els.bkBrowsePick.value);
    });
    els.bkSanPick.addEventListener("change", () => { els.bkSanGo.disabled = !els.bkSanPick.value; });
    els.bkSanGo.addEventListener("click", () => {
      if (els.bkSanPick.value) bkSanitize(els.bkSanPick.value, els.bkSanGo);
    });

    if (els.bkSysDrop) {
      const drop = els.bkSysDrop;
      ["dragenter", "dragover"].forEach((ev) =>
        drop.addEventListener(ev, (e) => {
          e.preventDefault();
          drop.classList.add("bk-drop-active");
        }));
      drop.addEventListener("dragleave", (e) => {
        if (!drop.contains(e.relatedTarget)) drop.classList.remove("bk-drop-active");
      });
      drop.addEventListener("dragend", () => drop.classList.remove("bk-drop-active"));
      drop.addEventListener("drop", (e) => {
        e.preventDefault();
        drop.classList.remove("bk-drop-active");
        const file = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
        if (!file) return;
        const dt = new DataTransfer();
        dt.items.add(file);
        els.bkSysFile.files = dt.files;
        updateBackupFileHint();
      });
    }
    updateBackupFileHint();

    els.bkSysBody.addEventListener("click", async (e) => {
      const dl = e.target.closest(".bk-sys-dl");
      if (dl) {
        try {
          dl.disabled = true;
          const fname = await downloadSystemBackup(dl.dataset.name);
          if (/\.gpg$/.test(fname)) setBkSysMsg(`Downloaded ${fname} (encrypted). Decrypt with: gpg -d ${fname} > ${dl.dataset.name}`, false);
        } catch (err) {
          setBkSysMsg("Download: " + err.message, true);
        } finally {
          dl.disabled = false;
        }
        return;
      }
      const ver = e.target.closest(".bk-sys-verify");
      if (ver) {
        try {
          ver.disabled = true;
          const r = await bkApi("/api/backups/system/verify", { name: ver.dataset.name });
          setBkSysMsg(`${r.name}: ${(BK_INTEG[r.integrity] || BK_INTEG.unchecked)[0]} — ${r.summary}.`, r.integrity === "damaged");
          await refreshSystemBackups();
        } catch (err) {
          setBkSysMsg("Verify: " + err.message, true);
        } finally {
          ver.disabled = false;
        }
        return;
      }
      const pin = e.target.closest(".bk-sys-pin");
      if (pin) {
        const on = pin.getAttribute("aria-pressed") !== "true";
        try {
          pin.disabled = true;
          await bkApi("/api/backups/system/pin", { name: pin.dataset.name, pinned: on });
          setBkSysMsg(on ? `${pin.dataset.name} is pinned: retention never deletes it.`
            : `${pin.dataset.name} is unpinned: retention may prune it again.`, false);
          await refreshSystemBackups();
        } catch (err) {
          setBkSysMsg("Pin: " + err.message, true);
        } finally {
          pin.disabled = false;
        }
        return;
      }
      const browse = e.target.closest(".bk-sys-browse");
      if (browse) {
        await browseSystemBackup(browse.dataset.name);
        return;
      }
      const san = e.target.closest(".bk-sys-san");
      if (san) {
        await bkSanitize(san.dataset.name, san);
        return;
      }
      const del = e.target.closest(".bk-sys-del");
      if (del) {
        const kind = bkKindOf(del.dataset.name);
        if (!(await window.twConfirm(`Delete ${kind === "system" ? "system backup" : kind === "sanitized" ? "sanitized export" : "uploaded backup"} "${del.dataset.name}"?` +
          (kind === "system" ? "\n\nThe file is removed from this router; downloaded and USB copies are not affected." : "")))) return;
        try {
          await postJSON("/api/backups/system/delete", { name: del.dataset.name });
          setBkSysMsg(`Deleted ${del.dataset.name}.`, false);
          if (bkContents && bkContents.backup === del.dataset.name) {
            els.bkSysContents.hidden = true;
            if (els.bkBrowseEmpty) els.bkBrowseEmpty.hidden = false;
            bkContents = null;
            hideBkPreview();
          }
          await refreshSystemBackups();
        } catch (err) {
          setBkSysMsg("Delete: " + err.message, true);
        }
      }
    });

    els.bkSysFiles.addEventListener("click", async (e) => {
      const dl = e.target.closest(".bk-file-dl");
      if (dl) {
        const url = "/api/backups/system/file?name=" + encodeURIComponent(dl.dataset.name) +
          "&file=" + encodeURIComponent(dl.dataset.file);
        window.location.href = url;
        return;
      }
      const rst = e.target.closest(".bk-file-rst");
      if (rst) await previewBkRestore(rst.dataset.name, rst.dataset.file);
    });
    els.bkSysFiles.addEventListener("change", (e) => {
      if (e.target.closest(".bk-file-chk")) updateBkMulti();
    });
    els.bkSysSvc.addEventListener("change", () => {
      const svc = els.bkSysSvc.value;
      if (!svc) return;
      els.bkSysFiles.querySelectorAll(".bk-file-chk").forEach((c) => { c.checked = c.dataset.svc === svc; });
      updateBkMulti();
      setBkSysMsg(`Selected every file of ${svc}. Choose "${els.bkSysMulti.textContent}" to see what would change.`, false);
    });
    if (els.bkSysPickAll) {
      els.bkSysPickAll.addEventListener("click", () => {
        const want = new Set(bkPickable());
        els.bkSysFiles.querySelectorAll(".bk-file-chk").forEach((c) => { c.checked = want.has(c); });
        updateBkMulti();
        if (want.size) setBkSysMsg(`Selected ${want.size} file${want.size === 1 ? "" : "s"}. Choose "${els.bkSysMulti.textContent}" to see what would change.`, false);
      });
    }
    els.bkSysPickNone.addEventListener("click", () => {
      els.bkSysFiles.querySelectorAll(".bk-file-chk").forEach((c) => { c.checked = false; });
      els.bkSysSvc.value = "";
      updateBkMulti();
    });
    els.bkSysMulti.addEventListener("click", previewBkMulti);

    if (els.bkSysPreview) els.bkSysPreview.addEventListener("click", onBkPreviewClick);
  }

  // ---- Single-file restore: preview (diff vs live) -> confirm(s) -> apply ----
  let bkPreview = null;

  async function bkApi(url, body) {
    const opts = body === undefined ? { cache: "no-store" } : {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body), cache: "no-store",
    };
    const res = await fetch(url, opts);
    if (res.status === 401) handleSessionExpired();
    let data = null;
    try { data = await res.json(); } catch (_) { data = null; }
    if (!res.ok || !data || !data.ok) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.data = data;
      throw err;
    }
    return data;
  }

  let bkMulti = null;
  let bkUnits = [];

  function hideBkPreview() {
    bkPreview = null;
    bkMulti = null;
    bkUnits = [];
    if (!els.bkSysPreview) return;
    els.bkSysPreview.hidden = true;
    els.bkSysPreview.innerHTML = "";
  }

  function bkDiffHtml(text) {
    return String(text || "").split("\n").map((l) => {
      const c = l.startsWith("@@") ? "bk-diff-hunk"
        : (l.startsWith("+") && !l.startsWith("+++")) ? "bk-diff-add"
          : (l.startsWith("-") && !l.startsWith("---")) ? "bk-diff-del" : "";
      return c ? `<span class="${c}">${esc(l)}</span>` : esc(l);
    }).join("\n");
  }

  function renderBkPreview(p) {
    const box = els.bkSysPreview;
    const kinds = { new: "New file", modified: "Changes the live file", identical: "Identical to the live file",
      firewall: "Firewall file", info: "Backup information" };
    let body = "";
    if (p.kind === "firewall" || p.kind === "info") {
      body = `<p class="bk-preview-meta">${esc(p.message || "")}</p>` +
        `<div class="bk-preview-actions">` +
        (p.kind === "firewall" ? `<button type="button" class="btn btn-sm btn-primary" data-bk-act="fwimport">Import as firewall snapshot</button>` : "") +
        `<button type="button" class="btn btn-sm" data-bk-act="close">Close</button></div>`;
    } else {
      const perms = p.perms || {};
      const diff = p.binary ? `<p class="muted">Binary file — no text diff (${formatBytes(p.old_size || 0)} → ${formatBytes(p.new_size || 0)}).</p>`
        : p.diff_note ? `<p class="muted">${esc(p.diff_note)}.</p>`
          : p.diff ? `<pre>${bkDiffHtml(p.diff)}</pre>` +
            (p.diff_truncated ? `<p class="muted">Diff truncated (${p.diff_lines} lines in total).</p>` : "")
            : "";
      body =
        `<p class="bk-preview-meta">Target <span class="mono">${esc(p.target)}</span> · ` +
        `permissions <span class="mono">${esc(perms.mode || "?")} ${esc(perms.owner || "")}</span> ` +
        `<span class="muted">(${esc(perms.source || "")})</span>` +
        (p.creates_dirs ? ` · creates <span class="mono">${esc(p.creates_dirs)}</span>` : "") +
        (p.restart_hint ? ` · afterwards: <span class="mono">${esc(p.restart_hint === "daemon-reload" ? "sudo systemctl daemon-reload" : p.restart_hint.indexOf(" ") > 0 ? "sudo " + p.restart_hint : "sudo systemctl restart " + p.restart_hint)}</span>` : "") +
        `</p>` +
        (p.strict ? `<div class="bk-preview-strict"><b>Needs a second confirmation:</b> this file ${esc(p.strict_reason || "is sensitive")}.</div>` : "") +
        diff +
        `<div class="bk-preview-actions">` +
        (p.kind === "identical"
          ? `<button type="button" class="btn btn-sm" disabled>Nothing to restore</button>`
          : `<button type="button" class="btn btn-sm btn-primary" data-bk-act="apply">Restore this file</button>`) +
        `<button type="button" class="btn btn-sm" data-bk-act="close">Cancel</button></div>`;
    }
    box.innerHTML =
      `<div class="bk-preview-head"><b>Restore preview</b> <span class="mono">${esc(p.member)}</span>` +
      `<span class="bk-kind">${esc(kinds[p.kind] || p.kind)}</span></div>` + body;
    box.hidden = false;
    box.scrollIntoView({ block: "nearest", behavior: bkSmooth() });
  }

  async function previewBkRestore(name, file) {
    try {
      const p = await bkApi("/api/backups/system/preview?name=" + encodeURIComponent(name) +
        "&file=" + encodeURIComponent(file));
      bkPreview = { name, file, p };
      renderBkPreview(p);
      setBkSysMsg("");
    } catch (err) {
      hideBkPreview();
      setBkSysMsg("Preview: " + err.message, true);
    }
  }

  const BK_KINDS = { new: "New file", modified: "Changes the live file", identical: "Identical to the live file",
    refused: "Cannot be restored" };

  function bkItemHtml(i) {
    const perms = i.perms || {};
    const diff = i.error ? `<p class="bk-msg-err">${esc(i.error)}</p>`
      : i.binary ? `<p class="muted">Binary file — no text diff (${formatBytes(i.old_size || 0)} → ${formatBytes(i.new_size || 0)}).</p>`
        : i.diff_note ? `<p class="muted">${esc(i.diff_note)}.</p>`
          : i.diff ? `<pre>${bkDiffHtml(i.diff)}</pre>` + (i.diff_truncated ? `<p class="muted">Diff truncated (${i.diff_lines} lines in total).</p>` : "")
            : "";
    const meta = i.error ? "" : `<p class="bk-preview-meta">Permissions <span class="mono">${esc(perms.mode || "?")} ${esc(perms.owner || "")}</span> ` +
      `<span class="muted">(${esc(perms.source || "")})</span>${i.creates_dirs ? ` · creates <span class="mono">${esc(i.creates_dirs)}</span>` : ""}` +
      `${i.strict ? ` · <b>second confirmation:</b> ${esc(i.strict_reason || "")}` : ""}</p>`;
    return `<details class="bk-multi-item"><summary><span class="mono">${esc(i.target)}</span> ` +
      `<span class="bk-kind">${esc(BK_KINDS[i.kind] || i.kind)}</span>${i.strict ? ' <span class="bk-kind bk-kind-strict">sensitive</span>' : ""}</summary>` +
      meta + diff + `</details>`;
  }

  function renderBkMulti(p) {
    const box = els.bkSysPreview;
    const counts = {};
    (p.items || []).forEach((i) => { counts[i.kind] = (counts[i.kind] || 0) + 1; });
    const summary = ["new", "modified", "identical", "refused"].filter((k) => counts[k])
      .map((k) => `${counts[k]} ${k === "new" ? "new" : k === "modified" ? "changed" : k === "identical" ? "identical" : "refused"}`).join(" · ");
    const units = (p.units || []).map((u) => esc(u.label)).join(", ");
    box.innerHTML =
      `<div class="bk-preview-head"><b>Restore preview</b> <span class="mono">${esc(p.service ? "service " + p.service : (p.items || []).length + " file(s)")}</span>` +
      `<span class="bk-kind">${esc(summary || "nothing selected")}</span></div>` +
      (p.firewall && p.firewall.length
        ? `<div class="bk-preview-strict">${p.firewall.length} firewall file(s) (${esc(p.firewall.join(", "))}) are never restored raw: ` +
          `<button type="button" class="btn btn-sm" data-bk-act="fwimport">Import as firewall snapshot</button></div>` : "") +
      (p.strict && p.strict.length ? `<div class="bk-preview-strict"><b>Needs a second confirmation:</b> the selection ${esc(p.strict.join("; "))}.</div>` : "") +
      `<div class="bk-multi-list">${(p.items || []).map(bkItemHtml).join("")}</div>` +
      (units ? `<p class="bk-preview-meta">Affected services: ${units}. Nothing is restarted automatically — you are offered the reload/restart after the restore.</p>` : "") +
      `<div class="bk-preview-actions">` +
      (p.changes ? `<button type="button" class="btn btn-sm btn-primary" data-bk-act="applymany">Restore ${p.changes} file${p.changes === 1 ? "" : "s"}</button>`
        : `<button type="button" class="btn btn-sm" disabled>Nothing to restore</button>`) +
      `<button type="button" class="btn btn-sm" data-bk-act="close">Cancel</button></div>`;
    const first = box.querySelector(".bk-multi-item");
    if (first && (p.items || []).length <= 3) box.querySelectorAll(".bk-multi-item").forEach((d) => { d.open = true; });
    box.hidden = false;
    box.scrollIntoView({ block: "nearest", behavior: bkSmooth() });
  }

  async function previewBkMulti() {
    if (!bkContents) return;
    const files = Array.from(els.bkSysFiles.querySelectorAll(".bk-file-chk:checked")).map((c) => c.dataset.file);
    if (!files.length) return;
    try {
      els.bkSysMulti.disabled = true;
      const p = await bkApi("/api/backups/system/preview-many", { name: bkContents.backup, files });
      hideBkPreview();
      bkMulti = { name: bkContents.backup, p };
      renderBkMulti(p);
      setBkSysMsg("");
    } catch (err) {
      setBkSysMsg("Preview: " + err.message, true);
    } finally {
      updateBkMulti();
    }
  }

  function bkUnitLabel(u) {
    return u.action === "restart" ? `Restart ${u.label}` : u.action === "reload" ? `Reload ${u.label}`
      : u.action === "daemon-reload" ? "Reload systemd units" : `Apply ${u.label}`;
  }

  function renderBkUnits(headHtml, units) {
    bkUnits = units || [];
    const box = els.bkSysPreview;
    const rows = bkUnits.map((u) => u.manual
      ? `<li class="bk-unit"><b>${esc(u.label)}</b>: <span class="muted">${esc(u.manual)}</span></li>`
      : `<li class="bk-unit${u.critical ? " bk-unit-critical" : ""}"><button type="button" class="btn btn-sm" data-bk-act="unit" data-unit="${esc(u.unit)}">${esc(bkUnitLabel(u))}</button>` +
        `${u.critical ? ' <span class="bk-kind bk-kind-strict">network-critical</span>' : ""} <span>${esc(u.warning || "")}</span>` +
        `${u.check ? ` <span class="muted">(runs <code>${esc(u.check)}</code> first)</span>` : ""}<span class="bk-unit-res"></span></li>`).join("");
    box.innerHTML = headHtml +
      (rows ? `<p class="bk-preview-meta">To apply the restored config, reload/restart only these services — when you are ready. Nothing was restarted.</p><ul class="bk-units">${rows}</ul>` : "") +
      `<div class="bk-preview-actions"><button type="button" class="btn btn-sm" data-bk-act="close">Done</button></div>`;
    box.hidden = false;
    box.scrollIntoView({ block: "nearest", behavior: bkSmooth() });
  }

  async function onBkUnitClick(b) {
    const ask = window.twConfirm;
    const u = bkUnits.find((x) => x.unit === b.dataset.unit);
    if (!u) return;
    if (!(await ask(`${bkUnitLabel(u)}?\n\n${u.warning || ""}${u.check ? `\n\n"${u.check}" runs first; nothing happens if it fails.` : ""}`))) return;
    if (u.critical && !(await ask(`SECOND CONFIRMATION — ${u.label} is network-critical.\n\n${u.warning}\n\n` +
      "Only continue if you can reach the router another way (console or a wired LAN port) should it go wrong."))) return;
    const res = b.parentElement.querySelector(".bk-unit-res");
    try {
      b.disabled = true;
      const r = await bkApi("/api/backups/system/service-action", { unit: u.unit, confirm_critical: !!u.critical });
      b.textContent = "Done";
      if (res) res.textContent = " — " + (r.pending ? r.message : `${r.action} OK${r.active ? ` (now ${r.active})` : ""}${r.check ? `, check ${r.check}` : ""}`);
    } catch (err) {
      b.disabled = false;
      if (res) {
        res.innerHTML = ` — <span class="bk-msg-err">${esc(err.message)}</span>` +
          (err.data && err.data.output ? `<pre>${esc(err.data.output)}</pre>` : "");
      }
    }
  }

  async function onBkMultiApply(b) {
    const ask = window.twConfirm;
    const { name, p } = bkMulti;
    const changing = (p.items || []).filter((i) => i.restorable && (i.kind === "new" || i.kind === "modified"));
    if (!changing.length) return;
    const list = changing.slice(0, 12).map((i) => "  " + i.target + (i.kind === "new" ? " (new)" : "")).join("\n") +
      (changing.length > 12 ? `\n  … and ${changing.length - 12} more` : "");
    if (!(await ask(`Restore ${changing.length} file(s) from ${name}?\n\n${list}\n\n` +
      "Every current file is copied to /var/lib/tuxwall/backups/pre-restore/ first; each write is atomic and if one " +
      "fails the files already written are put back. Services are not restarted."))) return;
    const strict = (p.strict || []).length > 0;
    if (strict && !(await ask(`SECOND CONFIRMATION — the selection ${p.strict.join("; ")}.\n\n` +
      "Only proceed if you trust this backup and know how to undo the change."))) return;
    try {
      b.disabled = true;
      const res = await bkApi("/api/backups/system/restore-files", {
        name, confirm_strict: strict,
        files: changing.map((i) => ({ file: i.member, expect_sha256: i.new_sha256, expect_live_sha256: i.old_sha256 })),
      });
      bkMulti = null;
      renderBkUnits(
        `<div class="bk-preview-head"><b>Restored ${res.restored.length} file${res.restored.length === 1 ? "" : "s"}</b>` +
        `<span class="bk-kind">from ${esc(name)}</span></div>` +
        `<p class="bk-preview-meta">${res.restored.map((r) => `<span class="mono">${esc(r.target)}</span>${r.created ? " (new)" : ""}`).join(", ")}` +
        (res.pre_restore ? ` · previous versions saved in <span class="mono">${esc(res.pre_restore)}</span>` : "") + `</p>`,
        res.units);
      setBkSysMsg(`Restored ${res.restored.length} file(s).` + (res.pre_restore ? ` Previous versions: ${res.pre_restore}.` : ""), false);
    } catch (err) {
      b.disabled = false;
      setBkSysMsg("Restore: " + err.message, true);
    }
  }

  async function onBkPreviewClick(e) {
    const b = e.target.closest("[data-bk-act]");
    if (!b) return;
    const act = b.dataset.bkAct;
    if (act === "close") { hideBkPreview(); return; }
    if (act === "unit") { await onBkUnitClick(b); return; }
    if (act === "applymany" && bkMulti) { await onBkMultiApply(b); return; }
    if (act === "fwimport" && bkMulti && !bkPreview) bkPreview = { name: bkMulti.name, file: "", p: {} };
    if (!bkPreview) return;
    const { name, file, p } = bkPreview;
    const ask = window.twConfirm;
    if (act === "fwimport") {
      try {
        b.disabled = true;
        const r = await bkApi("/api/backups/system/import-firewall", { name });
        els.bkSysPreview.innerHTML =
          `<div class="bk-preview-head"><b>Imported as firewall snapshot</b> <span class="mono">${esc(r.id)}</span></div>` +
          `<p class="bk-preview-meta">${esc(r.message || "")}</p>` +
          ((r.notes || []).length ? `<p class="muted">${esc(r.notes.join(" · "))}</p>` : "") +
          `<div class="bk-preview-actions"><button type="button" class="btn btn-sm btn-primary" data-bk-act="fwopen">Open firewall snapshots</button>` +
          `<button type="button" class="btn btn-sm" data-bk-act="close">Close</button></div>`;
      } catch (err) {
        b.disabled = false;
        setBkSysMsg("Firewall import: " + err.message, true);
      }
      return;
    }
    if (act === "fwopen") {
      hideBkPreview();
      if (window.twGo) await window.twGo("firewall", "settings");
      if (window.twFwSnapshots) window.twFwSnapshots();
      return;
    }
    if (act !== "apply") return;
    if (!(await ask(`Restore "${file}" from ${name}?\n\n` +
      (p.kind === "new" ? `This creates ${p.target} (mode ${(p.perms || {}).mode}).` : `This overwrites ${p.target} with the version shown in the preview.`) +
      " The current file is copied to /var/lib/tuxwall/backups/pre-restore/ first; the write is atomic. " +
      "Services are not restarted."))) return;
    if (p.strict && !(await ask(`SECOND CONFIRMATION — "${file}" ${p.strict_reason || "is sensitive"}.\n\n` +
      "Only proceed if you trust this backup and know how to undo the change."))) return;
    try {
      b.disabled = true;
      const res = await bkApi("/api/backups/system/restore-file", {
        name, file, confirm_strict: !!p.strict,
        expect_sha256: p.new_sha256, expect_live_sha256: p.old_sha256,
      });
      hideBkPreview();
      if (res.units && res.units.length) {
        renderBkUnits(`<div class="bk-preview-head"><b>Restored</b> <span class="mono">${esc(res.target)}</span>` +
          `<span class="bk-kind">mode ${esc(res.mode)}</span></div>` +
          (res.pre_restore ? `<p class="bk-preview-meta">Previous version saved to <span class="mono">${esc(res.pre_restore)}</span></p>` : ""),
          res.units);
      }
      setBkSysMsg(`Restored ${res.target} (mode ${res.mode}).` +
        (res.pre_restore ? ` Previous version saved to ${res.pre_restore}.` : ""), false);
    } catch (err) {
      b.disabled = false;
      setBkSysMsg("Restore: " + err.message, true);
    }
  }

  function renderUpdates(d) {
    els.sysUpdDistro.textContent = d.distro || "—";
    els.sysUpdKernel.textContent = d.kernel || "—";
    els.sysUpdChecked.textContent = d.last_check ? new Date(d.last_check * 1000).toLocaleString() : "Never";
    els.sysUpdLast.textContent = d.last_upgrade ? new Date(d.last_upgrade * 1000).toLocaleString() : "Never";
    els.sysUpdCount.textContent = d.upgradable >= 0 ? formatNumber(d.upgradable) : "—";
    const running = !!d.running;
    els.sysUpdProgress.hidden = !running;
    els.sysUpdCheck.disabled = running;
    els.sysUpdApply.disabled = running;

    let updState = "idle";
    let updLabel = "Not checked";
    if (d.upgradable > 0) {
      updState = "warn";
      updLabel = `${formatNumber(d.upgradable)} pending`;
    } else if (d.upgradable === 0) {
      updState = "ok";
      updLabel = "Up to date";
    } else if (d.last_check) {
      updLabel = "Unknown";
    }
    if (els.sysUpdCard) els.sysUpdCard.dataset.state = updState;
    if (els.sysUpdChip) {
      els.sysUpdChip.textContent = updLabel;
      els.sysUpdChip.dataset.state = updState;
    }

    const note = els.sysUpdNote;
    if (!running && d.upgradable > 0) {
      note.textContent = `${formatNumber(d.upgradable)} update${d.upgradable === 1 ? "" : "s"} available`;
      note.className = "upd-note upd-note-warn";
    } else if (!running && d.upgradable === 0) {
      note.textContent = "System is up to date";
      note.className = "upd-note upd-note-ok";
    } else if (!running && !d.last_check) {
      note.textContent = "Run a check to refresh the package cache.";
      note.className = "upd-note upd-note-muted";
    } else {
      note.textContent = "";
      note.className = "upd-note";
    }
    if (running) {
      const pct = d.percent != null ? Math.max(0, Math.min(100, d.percent)) : 0;
      els.sysUpdBar.style.width = pct + "%";
      els.sysUpdStatus.textContent = `${d.phase || "Working"} — ${pct}%`;
      els.sysUpdLog.textContent = (d.log || []).join("\n");
      els.sysUpdLog.scrollTop = els.sysUpdLog.scrollHeight;
    } else if (d.exit_code != null) {
      els.sysUpdStatus.textContent = d.exit_code === 0
        ? (d.last_upgrade ? "System update complete." : "Check complete.")
        : `Failed (exit ${d.exit_code}). See the log below or run 'Check for updates' for details.`;
      els.sysUpdLog.textContent = (d.log || []).join("\n");
    } else {
      els.sysUpdStatus.textContent = "";
      els.sysUpdLog.textContent = "";
    }
  }

  function stopUpdPoll() {
    if (state.updTimer) {
      clearInterval(state.updTimer);
      state.updTimer = null;
    }
  }

  function startUpdPoll() {
    if (state.updTimer) return;
    state.updTimer = setInterval(async () => {
      try {
        const d = await fetchJSON("/api/system/updates");
        renderUpdates(d);
        if (!d.running) stopUpdPoll();
      } catch (err) {
        showBanner(true, "Updates: " + err.message);
        stopUpdPoll();
      }
    }, 1000);
  }

  async function refreshUpdates() {
    try {
      const d = await fetchJSON("/api/system/updates");
      renderUpdates(d);
      if (d.running) startUpdPoll();
    } catch (err) {
      showBanner(true, "Updates: " + err.message);
    }
  }

  function bindUpdates() {
    els.sysUpdCheck.addEventListener("click", async () => {
      try {
        await postJSON("/api/system/updates/check", {});
        startUpdPoll();
        refreshUpdates();
      } catch (err) {
        showBanner(true, "Updates: " + err.message);
      }
    });
    els.sysUpdApply.addEventListener("click", async () => {
      if (!(await window.twConfirm("Install all available system updates now? This can take several minutes. A reboot may be recommended afterwards."))) return;
      try {
        await postJSON("/api/system/updates/apply", {});
        startUpdPoll();
        refreshUpdates();
      } catch (err) {
        showBanner(true, "Updates: " + err.message);
      }
    });
    els.sysReboot.addEventListener("click", async () => {
      if (!(await window.twConfirm("Reboot the router now? The dashboard and network go offline for about a minute."))) return;
      if (!(await window.twConfirm("Are you sure? All connections through this router will drop."))) return;
      try {
        await postJSON("/api/system/reboot", {});
        els.sysReboot.textContent = "Rebooting…";
        els.sysReboot.disabled = true;
      } catch (err) {
        showBanner(true, "Reboot: " + err.message);
      }
    });

    els.sysSvcRefresh.addEventListener("click", () => refreshServices());

    els.svcTabs.addEventListener("click", (ev) => {
      const t = ev.target.closest(".svc-tab");
      if (!t || t.classList.contains("active")) return;
      state.svcTab = t.dataset.tab;
      els.svcTabs.querySelectorAll(".svc-tab").forEach((x) => x.classList.toggle("active", x === t));
      renderServices();
    });

    els.sysServicesBody.addEventListener("click", async (ev) => {
      const btn = ev.target.closest("button[data-action]");
      if (!btn || btn.disabled) return;
      const unit = btn.dataset.unit;
      const action = btn.dataset.action;
      const warn = {
        stop: `Stop ${unit}? It will stay stopped until started again.`,
        restart: `Restart ${unit}? Active connections through it may drop.`,
        reload: `Reload ${unit}?`,
        start: `Start ${unit}?`,
      }[action];
      if (!(await window.twConfirm(warn))) return;
      btn.disabled = true;
      try {
        await postJSON("/api/system/services/action", { unit, action });
        showBanner(false);
        await refreshServices();
      } catch (err) {
        showBanner(true, `${unit} ${action}: ` + err.message);
        await refreshServices();
      }
    });
  }

  const BW_RX_FALLBACK = "#4f8cff";
  const BW_TX_FALLBACK = "#d29922";

  function logQuery() {
    return `source=${encodeURIComponent(els.logSource.value)}&lines=${els.logLines.value}&priority=${encodeURIComponent(els.logPriority.value)}`;
  }

  // Admins get the log as one element per line so a single "Ask AI" control
  // (scripts/ai-panel.js) can sit on the hovered or keyboard-picked line:
  // Tab reaches it, Up/Down/Home/End move it between lines.
  const logAsk = { raw: "", btn: null, line: null };
  const logSourceName = () => {
    const o = els.logSource.options[els.logSource.selectedIndex];
    return o ? o.text : (els.logSource.value || "journal");
  };
  function logAskText() {
    const line = logAsk.line ? logAsk.line.textContent.trim() : "";
    const lvl = els.logPriority.value ? els.logPriority.options[els.logPriority.selectedIndex].text : "";
    return "Explain this log line from " + logSourceName() + (lvl ? " (level filter: " + lvl + ")" : "") +
      ": what does it mean, is it a problem, and what should I do about it?\n\n```\n" + line.slice(0, 1500) + "\n```";
  }
  function logAskAttach(line, focus) {
    const b = logAsk.btn;
    if (!b || !line) return;
    if (logAsk.line && logAsk.line !== line) logAsk.line.classList.remove("is-cur");
    logAsk.line = line;
    if (b.parentNode !== line) line.appendChild(b);
    b.setAttribute("aria-label", "Ask AI about log line: " + line.textContent.trim().slice(0, 90));
    if (focus) {
      line.classList.add("is-cur");
      b.focus({ preventScroll: true });
      line.scrollIntoView({ block: "nearest" });
    }
  }
  function logAskInit() {
    if (logAsk.btn || !window.twAskButton) return logAsk.btn;
    const b = window.twAskButton({
      iconOnly: true,
      className: "log-ask",
      title: "Ask AI about this log line",
      text: logAskText,
      context: () => "Logs › " + logSourceName(),
    });
    if (!b) return null;
    b.setAttribute("aria-keyshortcuts", "ArrowUp ArrowDown Home End");
    b.addEventListener("keydown", (e) => {
      const cur = logAsk.line;
      if (!cur) return;
      let next = null;
      if (e.key === "ArrowUp") next = cur.previousElementSibling;
      else if (e.key === "ArrowDown") next = cur.nextElementSibling;
      else if (e.key === "Home") next = els.logView.firstElementChild;
      else if (e.key === "End") next = els.logView.lastElementChild;
      else return;
      e.preventDefault();
      if (next && next.classList.contains("log-ln")) logAskAttach(next, true);
    });
    b.addEventListener("blur", () => { if (logAsk.line) logAsk.line.classList.remove("is-cur"); });
    els.logView.addEventListener("mouseover", (e) => {
      const ln = e.target.closest && e.target.closest(".log-ln");
      if (ln && ln !== logAsk.line && document.activeElement !== logAsk.btn) logAskAttach(ln, false);
    });
    els.logView.addEventListener("click", (e) => {
      const ln = e.target.closest && e.target.closest(".log-ln");
      if (!ln || logAsk.btn.contains(e.target)) return;
      logAskAttach(ln, false);
      ln.classList.add("is-cur");
    });
    logAsk.btn = b;
    return b;
  }
  function renderLogLines(content) {
    const view = els.logView;
    if (content === logAsk.raw && view.firstChild) return;
    logAsk.raw = content;
    const btn = content && window.twAskAllowed && window.twAskAllowed() ? logAskInit() : null;
    if (!btn) {
      logAsk.line = null;
      view.classList.remove("has-ask");
      view.textContent = content || "(no log entries)";
      return;
    }
    const had = !!logAsk.line && logAsk.line.parentNode === view;
    const fromEnd = had ? view.children.length - Array.prototype.indexOf.call(view.children, logAsk.line) : 1;
    const focused = document.activeElement === btn;
    const lines = content.replace(/\n+$/, "").split("\n");
    const frag = document.createDocumentFragment();
    lines.forEach((t) => {
      const ln = document.createElement("span");
      ln.className = "log-ln";
      ln.textContent = t || " ";
      frag.appendChild(ln);
    });
    view.textContent = "";
    view.classList.add("has-ask");
    view.appendChild(frag);
    logAsk.line = null;
    logAskAttach(view.children[Math.max(0, view.children.length - fromEnd)] || view.lastElementChild, focused);
  }

  async function refreshLog() {
    try {
      const d = await fetchJSON(`/api/logs/tail?${logQuery()}`);
      const atBottom = els.logView.scrollHeight - els.logView.scrollTop - els.logView.clientHeight < 40;
      renderLogLines(d.content || "");
      els.logMeta.textContent = `${d.lines} line(s) · ${els.logSource.options[els.logSource.selectedIndex].text}`;
      if (els.logFollow.checked || atBottom) els.logView.scrollTop = els.logView.scrollHeight;
    } catch (err) {
      els.logMeta.textContent = err.message;
    }
  }

  async function loadLogSources() {
    try {
      const d = await fetchJSON("/api/logs/services");
      const cur = els.logSource.value;
      els.logSource.innerHTML = (d.sources || []).map((s) => `<option value="${esc(s.id)}">${esc(s.name)}</option>`).join("");
      if (cur && Array.from(els.logSource.options).some((o) => o.value === cur)) els.logSource.value = cur;
      refreshLog();
    } catch (err) {
      els.logMeta.textContent = err.message;
    }
  }

  function startLogTimer() {
    if (state.logTimer) return;
    state.logTimer = setInterval(() => {
      if (els.logFollow.checked) refreshLog();
    }, 5000);
  }

  function stopLogTimer() {
    if (state.logTimer) {
      clearInterval(state.logTimer);
      state.logTimer = null;
    }
  }

  function updateLogLive() {
    if (!els.logLive || !els.logFollow) return;
    const live = els.logFollow.checked;
    els.logLive.textContent = live ? "Live" : "Paused";
    els.logLive.classList.toggle("is-live", live);
    els.logLive.classList.toggle("is-paused", !live);
  }

  async function copyLogText(text) {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
        return true;
      }
    } catch (_) { /* fall through to execCommand */ }
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.setAttribute("readonly", "");
      ta.style.cssText = "position:fixed;top:-9999px;left:-9999px;opacity:0";
      document.body.appendChild(ta);
      ta.select();
      ta.setSelectionRange(0, text.length);
      const ok = document.execCommand("copy");
      ta.remove();
      return ok;
    } catch (_) {
      return false;
    }
  }

  function bindLogs() {
    els.logRefresh.addEventListener("click", refreshLog);
    els.logSource.addEventListener("change", refreshLog);
    els.logPriority.addEventListener("change", refreshLog);
    els.logLines.addEventListener("change", refreshLog);
    els.logFollow.addEventListener("change", () => {
      updateLogLive();
      if (els.logFollow.checked) refreshLog();
    });
    if (els.logCopy) {
      els.logCopy.addEventListener("click", async () => {
        const ok = await copyLogText(els.logView.classList.contains("has-ask") ? logAsk.raw : (els.logView.textContent || ""));
        const prev = els.logCopy.textContent;
        els.logCopy.textContent = ok ? "Copied" : "Copy failed";
        setTimeout(() => { els.logCopy.textContent = prev; }, 1400);
      });
    }
    updateLogLive();
  }

  function hexToRgba(hex, alpha) {
    const h = hex.replace("#", "");
    return `rgba(${parseInt(h.slice(0, 2), 16)},${parseInt(h.slice(2, 4), 16)},${parseInt(h.slice(4, 6), 16)},${alpha})`;
  }

  function cssVar(name, fallback) {
    // Overview uses a muted semantic palette so its chart data matches the
    // ov-mon monitor tiles; every other view keeps the active theme colours.
    let scope = document.documentElement;
    if (state && state.activeView === "overview" &&
        (name === "--accent" || name === "--green" || name === "--red" || name === "--amber")) {
      const ov = document.getElementById("view-overview");
      if (ov) scope = ov;
    }
    const v = getComputedStyle(scope).getPropertyValue(name).trim();
    if (!v) return fallback;
    if (/^#[0-9a-fA-F]{6}$/.test(v)) return v;
    return fallback;
  }

  // Smooth curve helper using Catmull-Rom → cubic bezier conversion
  // Centred 3-tap smoothing (0.25 / 0.5 / 0.25). Symmetric, so unlike an EMA
  // it adds no time lag — a peak stays on the sample it happened on. This
  // only affects the drawn line: every numeric readout still comes from the
  // raw series, so spikes are still reported at full height.
  function smoothSeries(values, passes) {
    const n = values.length;
    if (n < 3) return values;
    let out = values;
    for (let p = 0; p < (passes || 1); p++) {
      const src = out;
      const dst = new Array(n);
      dst[0] = src[0];
      dst[n - 1] = src[n - 1];
      for (let i = 1; i < n - 1; i++) {
        dst[i] = src[i - 1] * 0.25 + src[i] * 0.5 + src[i + 1] * 0.25;
      }
      out = dst;
    }
    return out;
  }

  // Pick a smoothing strength from how tightly samples are packed. At ~2.6px
  // per sample (300 bandwidth points in a ~790px card) the line zigzags at
  // the pixel level; wide cards with few points need no help.
  function smoothPasses(n, widthPx) {
    const pxPerSample = widthPx / Math.max(1, n - 1);
    if (pxPerSample >= 8) return 0;
    if (pxPerSample >= 4) return 1;
    return 2;
  }

  // Catmull-Rom written as cubic beziers. The control-point coefficient is
  // 1/6 — the value that makes the bezier actually match the spline. It was
  // 0.4, which overshot every point and invented up to ~24px of vertical
  // wobble that was never in the data.
  // Control points are additionally clamped to each segment's own y-range.
  // A bezier is contained by the convex hull of its control points, so this
  // makes overshoot impossible rather than merely smaller.
  function smoothCurvePath(ctx, pts) {
    if (pts.length < 2) return;
    ctx.moveTo(pts[0][0], pts[0][1]);
    if (pts.length === 2) { ctx.lineTo(pts[1][0], pts[1][1]); return; }
    const k = 1 / 6;
    for (let i = 0; i < pts.length - 1; i++) {
      const p0 = pts[Math.max(i - 1, 0)];
      const p1 = pts[i];
      const p2 = pts[i + 1];
      const p3 = pts[Math.min(i + 2, pts.length - 1)];
      const loY = Math.min(p1[1], p2[1]);
      const hiY = Math.max(p1[1], p2[1]);
      const clampY = (v) => (v < loY ? loY : v > hiY ? hiY : v);
      const cp1x = p1[0] + (p2[0] - p0[0]) * k;
      const cp1y = clampY(p1[1] + (p2[1] - p0[1]) * k);
      const cp2x = p2[0] - (p3[0] - p1[0]) * k;
      const cp2y = clampY(p2[1] - (p3[1] - p1[1]) * k);
      ctx.bezierCurveTo(cp1x, cp1y, cp2x, cp2y, p2[0], p2[1]);
    }
  }

  // Animated chart transitions (Overview CPU & Bandwidth).
  // Each refresh tweens plotted values from the previous snapshot to the
  // new one (~0.8s, ease-out) so the graphs glide instead of jump-cutting.
  // Length changes (new samples) are handled by resampling the old series
  // onto the new sample count. Skipped under prefers-reduced-motion.
  const chartTween = new WeakMap();
  const TWEEN_MS = 800;
  function tweenChartDraw(canvas, history, extra, drawFn, valIdx) {
    const target = (history || []).map((s) => s.slice());
    const to = target.map((s) => valIdx.map((k) => s[k]));
    const prev = chartTween.get(canvas);
    const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    if (reduceMotion || !prev || !prev.values.length || !to.length) {
      chartTween.set(canvas, { values: to, raf: 0 });
      drawFn(canvas, target, extra);
      return;
    }
    if (prev.raf) cancelAnimationFrame(prev.raf);
    const from = prev.values;
    const sample = (arr, j, outLen) => {
      if (!arr.length || !outLen) return 0;
      if (arr.length === 1 || outLen === 1) return arr[0];
      const p = (j * (arr.length - 1)) / (outLen - 1);
      const i0 = Math.floor(p), i1 = Math.min(arr.length - 1, i0 + 1);
      return arr[i0] + (arr[i1] - arr[i0]) * (p - i0);
    };
    const t0 = performance.now();
    const state = { values: to, raf: 0 };
    chartTween.set(canvas, state);
    const step = (t) => {
      const e = 1 - Math.pow(1 - Math.min(1, (t - t0) / TWEEN_MS), 3);
      const blended = target.map((row, j) => {
        const out = row.slice();
        valIdx.forEach((k, m) => {
          out[k] = sample(from[m] || [], j, to.length) * (1 - e) + to[j][m] * e;
        });
        return out;
      });
      drawFn(canvas, blended, extra);
      state.raf = e < 1 ? requestAnimationFrame(step) : 0;
    };
    state.raf = requestAnimationFrame(step);
  }

  // Live graph lane: every 2s (matching the fastest backend sampler)
  // the two Overview graphs repaint from fresh snapshots with current
  // values in their HTML legends. Gated on login + auto-refresh + the
  // Overview being visible; the 15s cycle remains the error reporter.
  let liveGraphsTimer = 0;
  function paintLiveGraphs(sys, bw, latSeries) {
    const fmtLiveMs = (v) => (v == null ? "—" : v >= 100 ? Math.round(v) + " ms" : v.toFixed(1) + " ms");
    if (Array.isArray(latSeries)) liveLatSnap = latSeries;
    const lastLat = liveLatSnap.length ? liveLatSnap[liveLatSnap.length - 1] : null;
    if (els.ovLatAvg) els.ovLatAvg.textContent = lastLat ? fmtLiveMs(lastLat[1]) : "—";
    if (els.ovLatMax) els.ovLatMax.textContent = lastLat ? fmtLiveMs(lastLat[2]) : "—";
    if (els.ovJitMdev) els.ovJitMdev.textContent = lastLat ? fmtLiveMs(lastLat[3]) : "—";
    if (!sys || !sys.ok || !bw || !bw.ok) return;
    const usage = sys.usage || {};
    if (els.ovResCpu) els.ovResCpu.textContent = usage.cpu_pct != null ? Math.round(usage.cpu_pct) + "%" : "—";
    if (els.ovResMem) els.ovResMem.textContent = usage.mem_pct != null ? usage.mem_pct.toFixed(1) + "%" : "—";
    liveSysSnap = sys;
    const ifaces = bw.interfaces || [];
    const totDown = ifaces.reduce((n, i) => n + (i.rx_bps || 0), 0);
    const totUp = ifaces.reduce((n, i) => n + (i.tx_bps || 0), 0);
    if (els.ovBwDown) els.ovBwDown.textContent = formatBits(totDown);
    if (els.ovBwUp) els.ovBwUp.textContent = formatBits(totUp);
    liveBwSnap = bw;
  }
  function liveChartsVisible() {
    return [els.ovResChart, els.ovBwChart, els.ovLatChart, els.ovJitChart]
      .some((c) => c && ovChartVisible.get(c) !== false);
  }

  function startLiveGraphs() {
    if (liveGraphsTimer) return;
    [els.ovResChart, els.ovBwChart, els.ovLatChart, els.ovJitChart].forEach(ovWatchChart);
    requestAnimationFrame(sweepFrame);
    liveGraphsTimer = setInterval(async () => {
      if (!state.authed || !els.auto.checked || state.activeView !== "overview" || document.hidden) return;
      if (!liveChartsVisible()) return;   // charts are scrolled away - nothing to paint
      try {
        const [sys, bw, latH] = await Promise.all([fetchJSON("/api/system"), fetchJSON("/api/bandwidth"), fetchJSON("/api/latency/history?hours=1").catch(() => ({ series: [] }))]);
        paintLiveGraphs(sys, bw, latH.series || []);
      } catch (_) { /* silent: the 15s cycle surfaces errors */ }
    }, 2000);
  }

  // Heart-monitor sweep (Overview CPU & Bandwidth).
  // Instead of redrawing on each poll, every animation frame resamples the
  // stored histories onto a moving 2-minute time grid, so the traces drift
  // left continuously like a live monitor. The existing draw functions do
  // the actual painting (axes, smoothing, glow, head dot), fed with
  // synthetic timestamped rows. New samples ease in via hold-last
  // interpolation at the leading edge -- no jumps, no tween fighting.
  let liveSysSnap = null, liveBwSnap = null, liveLatSnap = [];
  // Eased leading-edge values for the latency/jitter sweep (see below).
  let liveHead = { latAvg: null, latMax: null, jit: null, t: 0 };
  let liveScale = { lat: 0, jit: 0, t: 0 };
  const SWEEP_FAST_SEC = 300, SWEEP_FAST_PTS = 150;   // CPU, Bandwidth: live 5 min
  const SWEEP_SLOW_SEC = 3600, SWEEP_SLOW_PTS = 180; // Latency, Jitter: past hour
  // Resample value series onto a moving window ending now.
  function sweepRows(now, windowSec, pts, cols) {
    const t0 = now - windowSec;
    const rows = [];
    for (let i = 0; i < pts; i++) {
      const t = t0 + (windowSec * i) / (pts - 1);
      rows.push([t].concat(cols.map((c) => sweepValueAt(c, t))));
    }
    return rows;
  }
  function sweepValueAt(pairs, t) {
    // pairs: [[ts, v], ...] ascending. Hold edges, lerp between.
    const n = pairs.length;
    if (!n) return 0;
    if (t <= pairs[0][0]) return pairs[0][1];
    if (t >= pairs[n - 1][0]) return pairs[n - 1][1];
    let lo = 0, hi = n - 1;
    while (hi - lo > 1) {
      const mid = (lo + hi) >> 1;
      if (pairs[mid][0] <= t) lo = mid; else hi = mid;
    }
    const a = pairs[lo], b = pairs[hi];
    const f = (t - a[0]) / Math.max(1e-6, b[0] - a[0]);
    return a[1] + (b[1] - a[1]) * f;
  }
  // The latency/jitter charts show a full hour across ~900px, so one pixel is
  // about four seconds of data - repainting them 30x a second buys nothing.
  // They get a 1s cadence; only the 5-minute CPU/bandwidth traces sweep.
  const SWEEP_SLOW_REDRAW_MS = 1000;
  let _sweepSlowLast = 0;
  function paintLiveSweep() {
    const now = Date.now() / 1000;
    const nowMsAbs = now * 1000;
    const slowDue = (nowMsAbs - _sweepSlowLast) >= SWEEP_SLOW_REDRAW_MS;
    if (slowDue) _sweepSlowLast = nowMsAbs;
    const vis = (c) => c && ovChartVisible.get(c) !== false;
    const visSlow = (c) => slowDue && vis(c);
    // CPU & Memory: fast 5-minute sweep.
    const hist = (liveSysSnap && liveSysSnap.history) || [];
    if (!hist.length) {
      if (vis(els.ovResChart)) drawResourceChart(els.ovResChart, []);
    } else {
      if (vis(els.ovResChart)) drawResourceChart(els.ovResChart, sweepRows(now, SWEEP_FAST_SEC, SWEEP_FAST_PTS,
        [hist.map((r) => [r[0], r[1]]), hist.map((r) => [r[0], r[2]])]));
    }
    // Bandwidth.
    const ifaces = (liveBwSnap && liveBwSnap.interfaces) || [];
    const merged = mergeInterfaceHistory(ifaces);
    if (!merged.length) {
      if (vis(els.ovBwChart)) drawBandwidth(els.ovBwChart, [], 1);
    } else {
      let maxBps = 1;
      for (const m of merged) {
        if (m[1] > maxBps) maxBps = m[1];
        if (m[2] > maxBps) maxBps = m[2];
      }
      if (vis(els.ovBwChart)) drawBandwidth(els.ovBwChart, sweepRows(now, SWEEP_FAST_SEC, SWEEP_FAST_PTS,
        [merged.map((r) => [r[0], r[1]]), merged.map((r) => [r[0], r[2]])]), maxBps);
    }
    // WAN latency (avg + max) and jitter (mdev) share one history.
    const latBase = (liveSysSnap && liveSysSnap.latency && liveSysSnap.latency.baseline_ms) || 0;
    if (!slowDue) { /* latency/jitter not due this frame */ }
    else if (!liveLatSnap.length) {
      if (visSlow(els.ovLatChart)) drawLatencyChart(els.ovLatChart, [], 0);
      if (visSlow(els.ovJitChart)) drawJitterChart(els.ovJitChart, []);
    } else {
      const lRows = sweepRows(now, SWEEP_SLOW_SEC, SWEEP_SLOW_PTS,
        [liveLatSnap.map((r) => [r[0], r[1]]), liveLatSnap.map((r) => [r[0], r[2]])]);
      const jRows = sweepRows(now, SWEEP_SLOW_SEC, SWEEP_SLOW_PTS,
        [liveLatSnap.map((r) => [r[0], 0]), liveLatSnap.map((r) => [r[0], 0]), liveLatSnap.map((r) => [r[0], r[3]])]);
      // Ease the leading edge toward each new ping sample instead of
      // snapping: samples land roughly every 12s, and hold-last made the
      // head jump vertically on every one. tau ~0.7s glides to the truth.
      const lastRow = lRows.length - 1;
      const nowMs = now * 1000;
      const dtHead = liveHead.t ? Math.min(2, (nowMs - liveHead.t) / 1000) : 0;
      liveHead.t = nowMs;
      const kHead = dtHead > 0 ? 1 - Math.exp(-dtHead / 1.2) : 1;
      const easeHead = (key, target) => {
        if (liveHead[key] == null) liveHead[key] = target;
        liveHead[key] += (target - liveHead[key]) * kHead;
        return liveHead[key];
      };
      lRows[lastRow][1] = easeHead("latAvg", lRows[lastRow][1]);
      lRows[lastRow][2] = easeHead("latMax", lRows[lastRow][2]);
      jRows[lastRow][3] = easeHead("jit", jRows[lastRow][3]);
      // Stabilize the Y scales: jump to a new spike immediately (truthful),
      // then relax slowly when it ages out (no downward snap).
      let latMaxT = 1, jitMaxT = 0.5;
      for (const r of lRows) if (r[2] > latMaxT) latMaxT = r[2];
      for (const r of jRows) if (r[3] > jitMaxT) jitMaxT = r[3];
      latMaxT *= 1.15; jitMaxT *= 1.15;
      const kScale = dtHead > 0 ? 1 - Math.exp(-dtHead / 4) : 1;
      liveScale.lat = (!liveScale.lat || latMaxT > liveScale.lat)
        ? latMaxT : liveScale.lat + (latMaxT - liveScale.lat) * kScale;
      liveScale.jit = (!liveScale.jit || jitMaxT > liveScale.jit)
        ? jitMaxT : liveScale.jit + (jitMaxT - liveScale.jit) * kScale;
      if (visSlow(els.ovLatChart)) drawLatencyChart(els.ovLatChart, lRows, latBase, liveScale.lat);
      if (visSlow(els.ovJitChart)) drawJitterChart(els.ovJitChart, jRows, liveScale.jit);
    }
  }
  // paintLiveSweep() redraws four canvases from scratch off ~1000 resampled
  // points. At a full 60fps that was the heaviest thing on the Overview page
  // by a wide margin, so cap it to ~30fps (visually identical for a trace
  // that drifts a couple of pixels a second) and skip it outright when the
  // charts are not on screen.
  // Sweep frame budget. 20fps is visually identical for a trace that drifts a
  // couple of pixels a second, and roughly halves the cost of the heaviest
  // thing on this page. Override with localStorage tuxwall.sweepFps if needed.
  let SWEEP_MIN_MS = 50;
  try {
    const fps = parseFloat(localStorage.getItem("tuxwall.sweepFps"));
    if (fps > 0 && fps <= 60) SWEEP_MIN_MS = 1000 / fps;
  } catch (_) {}
  let _sweepLast = 0;
  let _sweepPaints = 0;
  function sweepFrame(ts) {
    const t = ts || 0;
    if (state.authed && els.auto.checked && state.activeView === "overview"
        && !document.hidden && (t - _sweepLast) >= SWEEP_MIN_MS && liveChartsVisible()) {
      _sweepLast = t;
      _sweepPaints++;
      paintLiveSweep();
    }
    requestAnimationFrame(sweepFrame);
  }

  function drawBandwidth(canvas, history, maxBps) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const w = rect.width, h = rect.height;
    ctx.clearRect(0, 0, w, h);

    const padT = 10, padB = 16, padL = 4, padR = 4;
    const pw = w - padL - padR;
    const ph = h - padT - padB;
    const n = history.length;
    if (n < 2) {
      ctx.fillStyle = cssVar("--muted", "#8b949e");
      ctx.font = "11px sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("Collecting samples…", w / 2, h / 2);
      return;
    }

    ctx.font = "10px sans-serif";
    ctx.textAlign = "left";
    const ticks = 4;
    for (let i = 0; i <= ticks; i++) {
      const y = padT + (ph * i) / ticks;
      ctx.strokeStyle = hexToRgba(cssVar("--text", "#e6edf3"), 0.06);
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 4]);
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + pw, y);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = hexToRgba(cssVar("--muted", "#8b949e"), 0.8);
      ctx.fillText(formatBits(maxBps * (1 - i / ticks)), padL + 2, y - 3);
    }

    ctx.textAlign = "center";
    const steps = Math.min(5, n);
    for (let i = 0; i < steps; i++) {
      const idx = Math.round((i * (n - 1)) / (steps - 1));
      const t = new Date(history[idx][0] * 1000);
      const label = `${String(t.getHours()).padStart(2, "0")}:${String(t.getMinutes()).padStart(2, "0")}:${String(t.getSeconds()).padStart(2, "0")}`;
      ctx.fillStyle = hexToRgba(cssVar("--muted", "#8b949e"), 0.8);
      ctx.fillText(label, padL + (pw * idx) / (n - 1), padT + ph + 11);
    }

    function drawSeries(series, color) {
      const plot = smoothSeries(series, smoothPasses(n, pw));
      const pts = [];
      for (let i = 0; i < n; i++) {
        const x = padL + (pw * i) / (n - 1);
        const y = padT + ph * Math.max(0, 1 - plot[i] / maxBps);
        pts.push([x, y]);
      }
      // Gradient fill
      const grad = ctx.createLinearGradient(0, padT, 0, padT + ph);
      grad.addColorStop(0, hexToRgba(color, 0.34));
      grad.addColorStop(1, hexToRgba(color, 0.02));
      ctx.beginPath();
      smoothCurvePath(ctx, pts);
      ctx.lineTo(padL + pw, padT + ph);
      ctx.lineTo(padL, padT + ph);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();
      // Smooth line
      ctx.save();
      ctx.beginPath();
      smoothCurvePath(ctx, pts);
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.shadowColor = hexToRgba(color, 0.45);
      ctx.shadowBlur = 6;
      ctx.stroke();
      ctx.restore();
      // Glowing head dot riding the latest sample.
      const lp = pts[pts.length - 1];
      if (lp) {
        ctx.save();
        ctx.beginPath();
        ctx.arc(lp[0], lp[1], 3, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.shadowColor = color;
        ctx.shadowBlur = 8;
        ctx.fill();
        ctx.restore();
      }
    }

    drawSeries(history.map((s) => s[2]), cssVar("--amber", BW_TX_FALLBACK));
    drawSeries(history.map((s) => s[1]), cssVar("--accent", BW_RX_FALLBACK));
  }

  // ── Bandwidth > Interfaces (TWChart mirrored areas, 3.5.0) ────────────────
  // One chart for every interface: download above the axis, upload below,
  // interface chips (with the live rates) to compare. Live = the API's 2 s
  // samples (/api/bandwidth); 1 h / 24 h / 7 d / 30 d = /api/bandwidth/history
  // (10 s averages for the last hour, vnstat for the rest). The strip under the
  // chart sums the focused interface (the chip switched on last).
  const BW_RANGES = {
    live: { sub: "last 10 minutes · 2 s samples", ttl: 0, word: "10 min" },
    "1h": { sub: "last hour · 10 s averages", ttl: 20000, word: "1 h" },
    "24h": { sub: "last 24 hours · 5 min averages", ttl: 60000, word: "24 h" },
    "7d": { sub: "last 7 days · hourly averages", ttl: 120000, word: "7 d" },
    "30d": { sub: "last 30 days · daily averages", ttl: 300000, word: "30 d" },
  };
  const BW_PALETTE = ["--accent", "--green", "--h-purple", "--h-teal", "--h-pink", "--h-orange", "--h-sky", "--red"];
  const bwG = {
    range: BW_RANGES[localStorage.getItem("tw.bw.range")] ? localStorage.getItem("tw.bw.range") : "live",
    sel: null, focus: localStorage.getItem("tw.bw.focus") || "",
    cache: {}, busy: {}, chart: null, live: null, names: [], wan: "", sqm: null, sqmAt: 0, chipsKey: "", view: null,
  };
  try {
    const s = JSON.parse(localStorage.getItem("tw.bw.ifaces") || "null");
    if (Array.isArray(s) && s.length) bwG.sel = new Set(s.map(String));
  } catch (_) { }

  function bwGraphInit() {
    const host = document.getElementById("bw-graph");
    if (!host || !window.TWChart) return false;
    if (bwG.chart) return true;
    bwG.chart = TWChart.create(host, {
      kind: "mirror", label: "Interface throughput: download above the axis, upload below",
      empty: "Collecting samples…", yFormat: TWChart.fmt.bitsShort,
      tip: (i) => bwGraphTip(i, false), describe: (i) => bwGraphTip(i, true),
    });
    host.twChart = bwG.chart;
    const seg = document.getElementById("bw-range");
    seg.addEventListener("click", (e) => {
      const b = e.target.closest(".seg-btn[data-range]");
      if (b && b.dataset.range !== bwG.range) bwGraphSetRange(b.dataset.range);
    });
    seg.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const ids = Object.keys(BW_RANGES);
      const i = (ids.indexOf(bwG.range) + (e.key === "ArrowRight" ? 1 : ids.length - 1)) % ids.length;
      e.preventDefault();
      bwGraphSetRange(ids[i]);
      seg.querySelector(`[data-range="${ids[i]}"]`).focus();
    });
    bwGraphChrome();
    bwGraphSqm();
    return true;
  }

  async function bwGraphSqm() {
    if (Date.now() - bwG.sqmAt < 300000) return;
    bwG.sqmAt = Date.now();
    try {
      const d = await fetchJSON("/api/sqm");
      if (d && d.ok) {
        bwG.sqm = d;
        if (d.wan && d.wan !== bwG.wan) { bwG.wan = d.wan; bwG.chipsKey = ""; if (bwG.live) bwGraphLive(bwG.live); }
      }
    } catch (_) { /* no SQM line */ }
  }

  function bwGraphSetRange(r) {
    bwG.range = r;
    try { localStorage.setItem("tw.bw.range", r); } catch (_) { }
    bwGraphChrome();
    bwGraphRender();
  }

  function bwGraphChrome() {
    document.querySelectorAll("#bw-range .seg-btn").forEach((b) => {
      const on = b.dataset.range === bwG.range;
      b.classList.toggle("active", on);
      b.setAttribute("aria-checked", on ? "true" : "false");
      b.tabIndex = on ? 0 : -1;
    });
    const sub = document.getElementById("bw-graph-sub");
    if (sub) sub.textContent = "Download above the line, upload below · " + BW_RANGES[bwG.range].sub;
  }

  function bwIfaceOrder(names) {
    const rank = (n) => (n === bwG.wan ? 0 : /^ifb/.test(n) ? 3 : /^(wg|tun|tap)/.test(n) ? 2 : 1);
    return names.slice().sort((a, b) => rank(a) - rank(b) || a.localeCompare(b, undefined, { numeric: true }));
  }

  function bwColor(name) {
    const i = bwG.names.indexOf(name);
    return BW_PALETTE[(i < 0 ? 0 : i) % BW_PALETTE.length];
  }

  // Live poll (every 3 s): chips with the current rates, and the chart when on Live.
  function bwGraphLive(d) {
    bwG.live = d;
    if (!bwGraphInit()) return;
    const ifaces = d.interfaces || [];
    bwG.names = bwIfaceOrder(ifaces.map((i) => i.name));
    if (!bwG.sel || ![...bwG.sel].some((n) => bwG.names.includes(n))) {
      bwG.sel = new Set([bwG.names.includes(bwG.wan) ? bwG.wan : bwG.names[0]].filter(Boolean));
    }
    if (!bwG.sel.has(bwG.focus)) bwG.focus = [...bwG.sel][0] || "";
    const key = bwG.names.join(",") + "|" + bwG.wan;
    const chips = document.getElementById("bw-chips");
    if (chips && key !== bwG.chipsKey) {
      bwG.chipsKey = key;
      TWChart.legend(chips, bwG.names.map((n) => ({
        id: n, label: n, color: bwColor(n), on: bwG.sel.has(n),
        title: n === bwG.wan ? "WAN interface" : /^ifb/.test(n) ? "SQM ingress (shaped download)" : "",
        extra: (n === bwG.wan ? '<span class="bw-chip-tag">WAN</span>' : /^ifb/.test(n) ? '<span class="bw-chip-tag">SQM</span>' : "") +
          '<span class="bw-chip-dn" aria-label="download">↓ <b>—</b></span><span class="bw-chip-up" aria-label="upload">↑ <b>—</b></span>',
      })), (id, on, btn) => {
        if (!on && bwG.sel.size <= 1) { btn.setAttribute("aria-pressed", "true"); return; }
        if (on) { bwG.sel.add(id); bwG.focus = id; } else { bwG.sel.delete(id); if (bwG.focus === id) bwG.focus = [...bwG.sel][0]; }
        try {
          localStorage.setItem("tw.bw.ifaces", JSON.stringify([...bwG.sel]));
          localStorage.setItem("tw.bw.focus", bwG.focus);
        } catch (_) { }
        bwGraphRender();
      });
    }
    ifaces.forEach((i) => {
      const b = chips && chips.querySelector(`.twc-chip[data-id="${CSS.escape(i.name)}"]`);
      if (!b) return;
      b.querySelector(".bw-chip-dn b").textContent = TWChart.fmt.bits(i.rx_bps);
      b.querySelector(".bw-chip-up b").textContent = TWChart.fmt.bits(i.tx_bps);
      b.classList.toggle("twc-focus", i.name === bwG.focus && bwG.sel.size > 1);
    });
    bwGraphRender();
  }

  function bwLiveSeries(d) {
    const step = d.interval || 2;
    const out = {};
    (d.interfaces || []).forEach((i) => {
      const h = i.history || [];
      out[i.name] = { t: h.map((s) => s[0] - step), dur: h.map(() => step), top: h.map((s) => s[1]), bottom: h.map((s) => s[2]) };
    });
    let x1 = 0;
    Object.values(out).forEach((s) => { if (s.t.length) x1 = Math.max(x1, s.t[s.t.length - 1] + step); });
    return { series: out, x1: x1 || Date.now() / 1000, span: 600 };
  }

  async function bwGraphFetch(r) {
    const c = bwG.cache[r];
    if ((c && Date.now() - c.at < BW_RANGES[r].ttl) || bwG.busy[r]) return;
    bwG.busy[r] = true;
    try {
      const d = await fetchJSON("/api/bandwidth/history?range=" + encodeURIComponent(r));
      if (d && d.ok) {
        bwG.cache[r] = { at: Date.now(), data: d };
        if (bwG.range === r) bwGraphRender();
      }
    } catch (_) { /* keep the last chart */ }
    finally { bwG.busy[r] = false; }
  }

  function bwGraphRender() {
    if (!bwG.chart) return;
    if (document.querySelector('#view-bandwidth .fw-pane[data-bw-pane="interfaces"]').hidden) return;
    const r = bwG.range;
    let src, hist = null;
    if (r === "live") {
      if (!bwG.live) return;
      src = bwLiveSeries(bwG.live);
    } else {
      bwGraphFetch(r);
      const c = bwG.cache[r];
      if (!c) { bwG.chart.setData(null); bwGraphStrip(null, null); return; }
      hist = c.data;
      const series = {};
      (hist.interfaces || []).forEach((i) => {
        const p = i.points || [];
        series[i.name] = { t: p.map((x) => x[0]), dur: p.map((x) => x[1]), top: p.map((x) => x[2]), bottom: p.map((x) => x[3]),
                           rxBytes: i.rx_bytes, txBytes: i.tx_bytes };
      });
      src = { series, x1: hist.now, span: hist.span };
    }
    const visible = bwG.names.filter((n) => bwG.sel.has(n) && src.series[n] && src.series[n].t.length);
    const single = visible.length === 1;
    const series = visible.map((n) => Object.assign({ id: n, label: n }, src.series[n], single
      ? { color: "--accent", colorBottom: "--amber" } : { color: bwColor(n), colorBottom: bwColor(n) }));
    const focus = series.find((s) => s.id === bwG.focus) || series[0];
    const lines = [], marks = [];
    let stats = null;
    if (focus) {
      stats = bwStats(focus, r);
      if (stats.p95 > 0) lines.push({ v: stats.p95, side: "top", label: "95th " + TWChart.fmt.bits(stats.p95), color: "--muted", dash: [2, 3] });
      if (stats.peakI >= 0 && stats.peak > 0) marks.push({ series: focus.id, i: stats.peakI, side: "top", label: "peak " + TWChart.fmt.bits(stats.peak) });
      const q = bwG.sqm;
      if (q && q.active && focus.id === q.wan && q.down_mbit) {
        lines.push({ v: q.down_mbit * 1e6, side: "top", label: "SQM limit " + TWChart.fmt.bits(q.down_mbit * 1e6), color: "--red", dash: [6, 4] });
        if (q.up_mbit) lines.push({ v: q.up_mbit * 1e6, side: "bottom", label: "SQM limit " + TWChart.fmt.bits(q.up_mbit * 1e6), color: "--red", dash: [6, 4] });
      }
    }
    bwG.view = { series, x0: src.x1 - src.span, x1: src.x1, lines, marks };
    bwG.chart.setData(series.length ? bwG.view : null);
    let coarse = "";
    if (focus && r === "7d") {
      const k = focus.dur.findIndex((d) => d <= 3600);
      if (k > 0) coarse = `Before ${TWChart.fmt.day(focus.t[k])} ${TWChart.fmt.clock(focus.t[k])}: daily averages (vnstat keeps hourly data for 4 days)`;
    }
    bwGraphStrip(focus ? Object.assign({ name: focus.id, color: single ? "--accent" : focus.color }, stats) : null, hist, coarse);
  }

  function bwStats(s, r) {
    let peak = -1, peakI = -1, rxB = 0, txB = 0, secs = 0;
    s.top.forEach((v, i) => {
      if (v > peak) { peak = v; peakI = i; }
      rxB += (v * s.dur[i]) / 8; txB += (s.bottom[i] * s.dur[i]) / 8; secs += s.dur[i];
    });
    if (r !== "live" && s.rxBytes != null) { rxB = s.rxBytes; txB = s.txBytes; }
    return {
      peak, peakI, peakT: peakI >= 0 ? s.t[peakI] : null, peakDur: peakI >= 0 ? s.dur[peakI] : 0,
      p95: TWChart.math.percentile(s.top, 95) || 0, rxB, txB,
      avgDn: secs ? (rxB * 8) / secs : 0, avgUp: secs ? (txB * 8) / secs : 0,
    };
  }

  function bwGraphStrip(st, hist, coarse) {
    const el = document.getElementById("bw-strip");
    if (!el) return;
    const f = TWChart.fmt;
    let html = "";
    if (st) {
      html += `<span class="twc-strip-name"><i style="--c:var(${esc(st.color)})"></i><span class="mono">${esc(st.name)}</span> · ${esc(BW_RANGES[bwG.range].word)}</span>` +
        `<span>total <span class="bw-dn">↓ <b>${esc(f.bytes(st.rxB))}</b></span> <span class="bw-up">↑ <b>${esc(f.bytes(st.txB))}</b></span></span>` +
        `<span>avg <span class="bw-dn">↓ <b>${esc(f.bits(st.avgDn))}</b></span> <span class="bw-up">↑ <b>${esc(f.bits(st.avgUp))}</b></span></span>` +
        (st.peak > 0 ? `<span>peak <span class="bw-dn">↓ <b>${esc(f.bits(st.peak))}</b></span> <span class="muted">${esc(f.span(st.peakT, st.peakDur))}</span></span>` : "") +
        (st.p95 > 0 ? `<span>95th <span class="bw-dn">↓ <b>${esc(f.bits(st.p95))}</b></span></span>` : "");
    }
    const notes = coarse ? [coarse] : [];
    if (bwG.range !== "live" && hist) {
      if (hist.available === false) notes.push(`Long ranges need vnstat: ${hist.error || "not available"}`);
      else {
        const have = new Set((hist.interfaces || []).map((i) => i.name));
        const miss = bwG.names.filter((n) => bwG.sel.has(n) && !have.has(n));
        if (miss.length) notes.push(`No history yet for ${miss.join(", ")} — added to vnstat, data appears within an hour`);
      }
    }
    if (notes.length) html += `<span class="twc-strip-note">${esc(notes.join(" · "))}</span>`;
    if (!html && bwG.range !== "live" && !hist) html = '<span class="muted">Loading history…</span>';
    el.innerHTML = html;
  }

  function bwGraphTip(i, plain) {
    const v = bwG.view;
    if (!v || !v.series.length) return "";
    const prim = v.series[0];
    if (i < 0 || i >= prim.t.length) return "";
    const time = prim.t[i] + prim.dur[i] / 2;
    const f = TWChart.fmt;
    const when = f.span(prim.t[i], prim.dur[i]);
    const rows = [];
    v.series.forEach((s) => {
      const k = TWChart.math.at(s, time);
      if (k >= 0) rows.push([s, s.top[k], s.bottom[k]]);
    });
    if (plain) return `${when}: ` + rows.map(([s, dn, up]) => `${s.label} down ${f.bits(dn)}, up ${f.bits(up)}`).join("; ");
    return `<div class="twc-tip-h">${esc(when)}</div>` + rows.map(([s, dn, up]) =>
      `<div class="twc-tip-row bw-tip-row"><i style="--c:var(${esc(v.series.length === 1 ? "--accent" : s.color)})"></i><span class="mono">${esc(s.label)}</span>` +
      `<b class="bw-dn">↓ ${esc(f.bits(dn))}</b><b class="bw-up">↑ ${esc(f.bits(up))}</b></div>`).join("");
  }

  function renderBandwidth(d) {
    if (!d.ok) {
      showBanner(true, d.error || "Bandwidth stats unavailable");
      return;
    }
    state.bwData = d;
    const ifaces = d.interfaces || [];
    const totDown = ifaces.reduce((n, i) => n + (i.rx_bps || 0), 0);
    const totUp = ifaces.reduce((n, i) => n + (i.tx_bps || 0), 0);
    els.bwDown.textContent = formatBits(totDown);
    els.bwUp.textContent = formatBits(totUp);
    els.bwWindow.textContent = formatDuration(d.max_samples * d.interval);
    els.bwSamples.textContent = formatNumber(d.max_samples);

    bwGraphLive(d);
    bwTopRefresh(false);

    const clients = d.clients || [];
    els.bwClientsEmpty.hidden = clients.length > 0;
    if (d.clients_error) {
      els.bwClientsEmpty.hidden = false;
      els.bwClientsEmpty.textContent = d.clients_error;
      els.bwClientsBody.innerHTML = "";
      return;
    }
    bwcRender(clients);
  }

  // ── Bandwidth > Clients (3.6.x): by network, sorted by usage ─────────────
  // Networks from GET /api/interfaces (subnets; 5 min cache). Per network a
  // chip with its share of all traffic (click: show only that network), a
  // "top talkers" bar list (received + sent since the counters started) and
  // the table grouped by network, busiest first, with a bar behind each total.
  const bwC = { nets: null, netsAt: 0, net: localStorage.getItem("tw.bwc.net") || "", focus: "" };
  const BWC_NET_COLORS = ["--h-violet", "--h-teal", "--h-pink", "--h-slate", "--h-sky", "--h-purple"];  // not blue/orange: those are received/sent
  function bwcIp4(ip) {
    const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip || "");
    return m ? ((+m[1] << 24) >>> 0) + (+m[2] << 16) + (+m[3] << 8) + +m[4] : null;
  }
  async function bwcNets() {
    if (bwC.nets && Date.now() - bwC.netsAt < 300000) return bwC.nets;
    bwC.netsAt = Date.now();
    try {
      const d = await fetchJSON("/api/interfaces");
      bwC.nets = (d.networks || []).filter((n) => n.subnet && n.role !== "wan").map((n) => {
        const [a, b] = String(n.subnet).split("/");
        const base = bwcIp4(a), bits = +b;
        return base == null || !(bits >= 0 && bits <= 32) ? null
          : { id: n.id, name: n.name || n.id, base, mask: bits ? (~0 << (32 - bits)) >>> 0 : 0, subnet: n.subnet };
      }).filter(Boolean);
    } catch (_) { bwC.nets = bwC.nets || []; }
    if (state.bwData) bwcRender(state.bwData.clients || []);
    return bwC.nets;
  }
  function bwcNetOf(ip) {
    const v = bwcIp4(ip);
    if (v != null) {
      for (const n of bwC.nets || []) if (((v & n.mask) >>> 0) === ((n.base & n.mask) >>> 0)) return n;
      const p = ip.split(".").slice(0, 3).join(".");
      return { id: "p" + p, name: p + ".x", subnet: p + ".0/24" };
    }
    return { id: "v6", name: "IPv6", subnet: "" };
  }
  function bwcRender(clients) {
    if (!bwC.nets) bwcNets();
    const tot = (c) => (c.rx_bytes || 0) + (c.tx_bytes || 0);
    const groups = new Map();
    clients.forEach((c) => {
      const n = bwcNetOf(c.ip);
      if (!groups.has(n.id)) groups.set(n.id, { net: n, rows: [], total: 0, rate: 0 });
      const g = groups.get(n.id);
      g.rows.push(c); g.total += tot(c); g.rate += (c.rx_bytes_per_s || 0) + (c.tx_bytes_per_s || 0);
    });
    const gl = [...groups.values()].sort((a, b) => b.total - a.total);
    gl.forEach((g, i) => { g.color = BWC_NET_COLORS[i % BWC_NET_COLORS.length]; g.rows.sort((a, b) => tot(b) - tot(a)); });
    if (bwC.net && !groups.has(bwC.net)) bwC.net = "";
    const all = gl.reduce((a, g) => a + g.total, 0) || 1;
    // network chips: share of all traffic, click to show only that network
    const nets = document.getElementById("bwc-nets");
    nets.hidden = gl.length < 1;
    nets.innerHTML = `<div class="bwc-share" aria-hidden="true">${gl.map((g) =>
        `<i style="width:${((g.total / all) * 100).toFixed(2)}%;--c:var(${g.color})"></i>`).join("")}</div>` +
      gl.map((g) => `<button type="button" class="bwc-net${bwC.net === g.net.id ? " on" : ""}" data-bwc-net="${esc(g.net.id)}" aria-pressed="${bwC.net === g.net.id}"
          style="--c:var(${g.color})" title="${esc(g.net.subnet)} · show only this network (click again for all)">
          <i></i><span class="bwc-net-n">${esc(g.net.name)}</span><b>${esc(formatBytes(g.total))}</b>
          <span class="muted">${Math.round((g.total / all) * 100)} % · ${g.rows.length} device${g.rows.length === 1 ? "" : "s"}</span></button>`).join("");
    // top talkers: the 8 busiest devices of the shown network(s)
    const shown = bwC.net ? gl.filter((g) => g.net.id === bwC.net) : gl;
    const ranked = shown.flatMap((g) => g.rows.map((c) => [c, g])).sort((a, b) => tot(b[0]) - tot(a[0]));
    const top = ranked.slice(0, 8), lead = top.length ? tot(top[0][0]) || 1 : 1;
    document.getElementById("bwc-list").innerHTML = top.length && tot(top[0][0]) > 0 ? top.map(([c, g]) => {
      const name = c.hostname || c.ip, rx = c.rx_bytes || 0, tx = c.tx_bytes || 0;
      return `<li class="bwc-row${bwC.focus === c.ip ? " on" : ""}" data-bwc-ip="${esc(c.ip)}" tabindex="0" style="--c:var(${g.color})"
          title="${esc(name)} (${esc(c.ip)}, ${esc(g.net.name)}): received ${esc(formatBytes(rx))}, sent ${esc(formatBytes(tx))}. Click to find it in the table.">
        <span class="bwc-name"><i></i>${esc(name)}</span>
        <span class="bwc-bar" aria-hidden="true"><i class="bwc-dn" style="width:${((rx / lead) * 100).toFixed(1)}%"></i><i class="bwc-up" style="width:${((tx / lead) * 100).toFixed(1)}%"></i></span>
        <span class="bwc-num"><b>${esc(formatBytes(rx + tx))}</b><span class="muted">${Math.round(((rx + tx) / all) * 100)} %</span></span></li>`;
    }).join("") : '<li class="empty empty-sm">No traffic counted yet.</li>';
    // table: grouped by network, busiest first; bars behind the totals
    const maxRx = Math.max(1, ...clients.map((c) => c.rx_bytes || 0)), maxTx = Math.max(1, ...clients.map((c) => c.tx_bytes || 0));
    els.bwClientsBody.innerHTML = shown.map((g) => `
      <tr class="bwc-group tw-group-row" style="--c:var(${g.color})"><td colspan="6"><i></i><b>${esc(g.net.name)}</b>
        <span class="muted">${esc(g.net.subnet)} · ${g.rows.length} device${g.rows.length === 1 ? "" : "s"} · ${esc(formatBytes(g.total))}</span></td></tr>` +
      g.rows.map((c) => `
      <tr data-bwc-ip="${esc(c.ip)}"${bwC.focus === c.ip ? ' class="bwc-focus"' : ""}>
        <td>
          <span class="bw-client-status"></span>
          <span class="mono">${esc(c.ip)}</span>${c.hostname ? `<span class="muted"> · ${esc(c.hostname)}</span>` : ""}
        </td>
        <td class="mono">${esc(c.mac || "—")}</td>
        <td>
          <span class="bw-arrow bw-arrow-down ${(c.rx_bytes_per_s || 0) > 1024 ? 'bw-arrow-active' : ''}">↓</span>
          <span class="mono">${formatMBs(c.rx_bytes_per_s)}</span>
        </td>
        <td>
          <span class="bw-arrow bw-arrow-up ${(c.tx_bytes_per_s || 0) > 1024 ? 'bw-arrow-active' : ''}">↑</span>
          <span class="mono">${formatMBs(c.tx_bytes_per_s)}</span>
        </td>
        <td class="bwc-tot" style="--w:${(((c.rx_bytes || 0) / maxRx) * 100).toFixed(1)}%">${formatBytes(c.rx_bytes)}</td>
        <td class="bwc-tot bwc-tot-up" style="--w:${(((c.tx_bytes || 0) / maxTx) * 100).toFixed(1)}%">${formatBytes(c.tx_bytes)}</td>
      </tr>`).join("")).join("");
    if (!bwC.wired) {
      bwC.wired = true;
      nets.addEventListener("click", (e) => {
        const b = e.target.closest("[data-bwc-net]");
        if (!b) return;
        bwC.net = bwC.net === b.dataset.bwcNet ? "" : b.dataset.bwcNet;
        try { localStorage.setItem("tw.bwc.net", bwC.net); } catch (_) { }
        if (state.bwData) bwcRender(state.bwData.clients || []);
      });
      const list = document.getElementById("bwc-list");
      const go = (e) => {
        const li = e.target.closest("[data-bwc-ip]");
        if (!li) return;
        bwC.focus = bwC.focus === li.dataset.bwcIp ? "" : li.dataset.bwcIp;
        if (state.bwData) bwcRender(state.bwData.clients || []);
        const tr = bwC.focus && els.bwClientsBody.querySelector(`tr[data-bwc-ip="${CSS.escape(bwC.focus)}"]`);
        if (tr) {
          const t = tr.closest("table");
          if (tr.classList.contains("tw-row-capped") && t) { const more = t.closest(".card").querySelector(".tw-more-btn"); if (more) more.click(); }
          tr.scrollIntoView({ block: "center", behavior: "smooth" });
        }
      };
      list.addEventListener("click", go);
      list.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); go(e); } });
    }
  }

  // ── Bandwidth > Top Downloaders (3.5.0) ──────────────────────────────────
  // Devices ranked by traffic: Now = current rates, 1 h / 24 h / 7 d = the
  // API's per-device history (GET /api/bandwidth/top; 5 min / hourly buckets
  // saved across restarts). One stacked share bar (top 8 + others), a summary
  // line, the ranked list (top 10, "Show all" scrolls inside the card), a
  // tooltip per row (hover/focus) and click/Enter -> the device panel
  // (admins with device monitoring) or the Clients list filtered to it.
  const BWT_RANGES = {
    now: { word: "right now", ttl: 2500, fill: "" },
    "1h": { word: "in the last hour", ttl: 30000, fill: "1 h fills in over the hour" },
    "24h": { word: "in the last 24 hours", ttl: 60000, fill: "24 h fills in over the day" },
    "7d": { word: "in the last 7 days", ttl: 120000, fill: "7 d fills in over the week" },
  };
  const BWT_DIRS = { down: "download", up: "upload", total: "traffic" };
  const BWT_TOP = 10, BWT_BAR = 8;
  const BWT_PALETTE = ["--accent", "--green", "--h-purple", "--h-teal", "--h-pink", "--h-orange", "--h-sky", "--amber"];
  const BWT_ICON = {
    tv: '<rect x="3" y="5" width="18" height="12" rx="2"/><path d="M8 21h8"/>',
    computer: '<rect x="4" y="5" width="16" height="11" rx="1.5"/><path d="M2 19h20"/>',
    phone: '<rect x="7" y="3" width="10" height="18" rx="2"/><path d="M11 18h2"/>',
    tablet: '<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M11 18h2"/>',
    console: '<path d="M7 9h10a4 4 0 0 1 4 4v1a3 3 0 0 1-5.2 2L14 14h-4l-1.8 2A3 3 0 0 1 3 14v-1a4 4 0 0 1 4-4z"/><path d="M8 11v3M6.5 12.5h3"/>',
    camera: '<rect x="3" y="7" width="13" height="10" rx="2"/><path d="m16 11 5-3v8l-5-3"/>',
    printer: '<path d="M7 9V4h10v5"/><rect x="4" y="9" width="16" height="7" rx="1.5"/><path d="M7 14h10v6H7z"/>',
    speaker: '<rect x="6" y="3" width="12" height="18" rx="2"/><circle cx="12" cy="14" r="3"/><path d="M12 7h.01"/>',
    nas: '<rect x="4" y="4" width="16" height="7" rx="1.5"/><rect x="4" y="13" width="16" height="7" rx="1.5"/><path d="M8 7.5h.01M8 16.5h.01"/>',
    iot: '<circle cx="12" cy="12" r="2"/><path d="M8.5 8.5a5 5 0 0 0 0 7M15.5 8.5a5 5 0 0 1 0 7M5.6 5.6a9 9 0 0 0 0 12.8M18.4 5.6a9 9 0 0 1 0 12.8"/>',
    network: '<rect x="3" y="13" width="18" height="7" rx="1.5"/><path d="M7 16.5h.01M11 16.5h.01M12 13V8M8 6a6 6 0 0 1 8 0"/>',
    "vpn-client": '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    unknown: '<rect x="4" y="4" width="16" height="16" rx="3"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .8-1 1.5M12 16.5h.01"/>',
  };
  const BWT_TYPE = { tv: "TV", computer: "Computer", phone: "Phone", tablet: "Tablet", console: "Game console", camera: "Camera",
    printer: "Printer", speaker: "Speaker", nas: "Storage (NAS)", iot: "Smart-home device", network: "Network device",
    "vpn-client": "VPN client", unknown: "Device" };
  const bwT = {
    range: BWT_RANGES[localStorage.getItem("tw.bw.top.range")] ? localStorage.getItem("tw.bw.top.range") : "now",
    dir: BWT_DIRS[localStorage.getItem("tw.bw.top.dir")] ? localStorage.getItem("tw.bw.top.dir") : "down",
    data: null, key: "", at: 0, busy: false, all: false, bound: false, entered: false, hover: "", error: "",
  };

  function bwTopVisible() {
    const pane = document.querySelector('#view-bandwidth .fw-pane[data-bw-pane="top"]');
    return !!pane && !pane.hidden && state.activeView === "bandwidth";
  }

  async function bwTopRefresh(force) {
    if (!bwTopInit() || !bwTopVisible()) return;
    const key = bwT.range + "/" + bwT.dir;
    if (!force && bwT.key === key && Date.now() - bwT.at < BWT_RANGES[bwT.range].ttl) return;
    if (bwT.busy) { bwT.again = true; return; }
    bwT.busy = true;
    try {
      const d = await fetchJSON(`/api/bandwidth/top?range=${encodeURIComponent(bwT.range)}&dir=${encodeURIComponent(bwT.dir)}`);
      if (key === bwT.range + "/" + bwT.dir) {
        bwT.data = d; bwT.key = key; bwT.at = Date.now(); bwT.error = "";
        bwTopRender();
      }
    } catch (err) {
      if (key === bwT.range + "/" + bwT.dir) { bwT.error = err.message || "error"; bwT.data = null; bwT.key = ""; bwTopRender(); }
    } finally {
      bwT.busy = false;
      if (bwT.again) { bwT.again = false; if (bwT.key !== bwT.range + "/" + bwT.dir) bwTopRefresh(true); }
    }
  }

  function bwTopSeg(id, attr, cur, ids, set) {
    const seg = document.getElementById(id);
    seg.addEventListener("click", (e) => {
      const b = e.target.closest(`.seg-btn[data-${attr}]`);
      if (b && b.dataset[attr] !== cur()) set(b.dataset[attr]);
    });
    seg.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowRight" && e.key !== "ArrowLeft") return;
      const i = (ids.indexOf(cur()) + (e.key === "ArrowRight" ? 1 : ids.length - 1)) % ids.length;
      e.preventDefault();
      set(ids[i]);
      seg.querySelector(`[data-${attr}="${ids[i]}"]`).focus();
    });
  }

  function bwTopInit() {
    if (bwT.bound) return true;
    const list = document.getElementById("bw-top-list");
    if (!list || !window.TWChart) return false;
    bwT.bound = true;
    bwTopSeg("bw-top-range", "range", () => bwT.range, Object.keys(BWT_RANGES), (r) => {
      bwT.range = r; bwT.all = false;
      try { localStorage.setItem("tw.bw.top.range", r); } catch (_) { }
      bwTopChrome(); bwTopRender(); bwTopRefresh(true);
    });
    bwTopSeg("bw-top-dir", "dir", () => bwT.dir, Object.keys(BWT_DIRS), (d) => {
      bwT.dir = d;
      try { localStorage.setItem("tw.bw.top.dir", d); } catch (_) { }
      bwTopChrome(); bwTopRender(); bwTopRefresh(true);
    });
    document.getElementById("bw-top-more").addEventListener("click", () => {
      bwT.all = !bwT.all;
      bwTopRender();
      if (!bwT.all) list.scrollTop = 0;
    });
    const rowOf = (e) => e.target.closest(".bw-top-row");
    list.addEventListener("pointerover", (e) => { const r = rowOf(e); if (r && e.pointerType === "mouse") { bwT.hover = r.dataset.key; bwTopTip(r); } });
    list.addEventListener("pointerleave", () => { bwT.hover = ""; if (!list.contains(document.activeElement)) bwTopTip(null); });
    list.addEventListener("focusin", (e) => { const r = rowOf(e); if (r) bwTopTip(r); });
    list.addEventListener("focusout", (e) => { if (!list.contains(e.relatedTarget)) bwTopTip(bwT.hover ? list.querySelector(`.bw-top-row[data-key="${CSS.escape(bwT.hover)}"]`) : null); });
    list.addEventListener("scroll", () => bwTopTip(null), { passive: true });
    list.addEventListener("click", (e) => { const r = rowOf(e); if (r) bwTopOpen(r.dataset.key); });
    list.addEventListener("keydown", (e) => {
      const r = rowOf(e);
      if (!r) return;
      const rows = [...list.querySelectorAll(".bw-top-row")];
      let i = rows.indexOf(r);
      if (e.key === "ArrowDown") i++;
      else if (e.key === "ArrowUp") i--;
      else if (e.key === "Home") i = 0;
      else if (e.key === "End") i = rows.length - 1;
      else if (e.key === "Escape") { bwTopTip(null); return; }
      else return;
      e.preventDefault();
      const t = rows[Math.max(0, Math.min(rows.length - 1, i))];
      if (t) t.focus();
    });
    bwTopChrome();
    return true;
  }

  function bwTopChrome() {
    [["bw-top-range", "range", bwT.range], ["bw-top-dir", "dir", bwT.dir]].forEach(([id, attr, cur]) => {
      document.querySelectorAll(`#${id} .seg-btn`).forEach((b) => {
        const on = b.dataset[attr] === cur;
        b.classList.toggle("active", on);
        b.setAttribute("aria-checked", on ? "true" : "false");
        b.tabIndex = on ? 0 : -1;
      });
    });
    const sub = document.getElementById("bw-top-sub");
    if (sub) sub.textContent = `Devices ranked by ${BWT_DIRS[bwT.dir]} ${BWT_RANGES[bwT.range].word}`;
  }

  function bwTopAmount(v, d) {
    return d && d.range === "now" ? TWChart.fmt.bits((v || 0) * 8) : TWChart.fmt.bytes(v || 0);
  }

  function bwTopZone(r) {
    const z = r.zone || "";
    if (!z && !r.zone_name) return "";
    const label = z === "vpn" ? "VPN" : (r.zone_name || z.toUpperCase());
    const cls = z === "lan" ? "badge badge-static" : z === "vpn" ? "badge badge-ok" : "badge";
    return `<span class="${cls} bw-top-zone" title="${esc(r.zone_name || label)}">${esc(label)}</span>`;
  }

  function bwTopSpark(r, color) {
    const p = TWChart.math.spark(r.spark || [], 64, 20, 2);
    if (!p.line) return "";
    return `<svg class="bw-top-spark" viewBox="0 0 64 20" aria-hidden="true" style="--c:var(${color})"><path class="bw-top-spark-a" d="${p.area}"/><path class="bw-top-spark-l" d="${p.line}"/></svg>`;
  }

  function bwTopRender() {
    const list = document.getElementById("bw-top-list");
    if (!list) return;
    const bar = document.getElementById("bw-top-bar");
    const sumEl = document.getElementById("bw-top-summary");
    const more = document.getElementById("bw-top-more");
    const foot = document.getElementById("bw-top-foot");
    const d = bwT.data && bwT.key === bwT.range + "/" + bwT.dir ? bwT.data : null;
    const f = TWChart.fmt;
    const empty = (msg) => {
      list.innerHTML = `<li class="bw-top-empty empty empty-sm">${esc(msg)}</li>`;
      bar.innerHTML = ""; bar.hidden = true;
      more.hidden = true;
      foot.hidden = !sumEl.textContent.trim();
      list.classList.remove("bw-top-all");
      bwTopTip(null);
    };
    if (!d) {
      sumEl.innerHTML = bwT.error ? "" : '<span class="muted">Loading…</span>';
      empty(bwT.error ? `Could not load the device ranking: ${bwT.error}` : "Loading…");
      return;
    }
    const devs = (d.devices || []).filter((r) => r.value > 0);
    const rw = BWT_RANGES[d.range] || BWT_RANGES.now;
    const partial = d.range !== "now" && (!d.since || d.since > d.start + d.step);
    const notes = [];
    if (partial && d.since && devs.length) notes.push(`History since ${f.day(d.since)} ${f.clock(d.since)} — ${rw.fill}`);
    sumEl.innerHTML = (devs.length
      ? `<span>${d.range === "now" ? "now" : "total"} <b class="bw-top-tot">${esc(bwTopAmount(d.total, d))}</b> ${esc(BWT_DIRS[d.dir])}${d.range === "now" ? "" : " " + esc(rw.word)}</span>` +
        `<span><b>${devs.length}</b> active device${devs.length === 1 ? "" : "s"}</span>` +
        (d.range !== "now" ? `<span>↓ <b>${esc(f.bytes(d.total_rx))}</b> ↑ <b>${esc(f.bytes(d.total_tx))}</b></span>` : "")
      : "") + (notes.length ? `<span class="twc-strip-note">${esc(notes.join(" · "))}</span>` : "");
    if (!devs.length) {
      if (d.error) empty(d.error);
      else if (d.range === "now") empty("No client traffic right now.");
      else if (partial) empty(`History starts now — ${rw.fill}`);
      else empty(`No client traffic ${rw.word}.`);
      return;
    }
    // stacked share bar: top 8 + others
    const sh = TWChart.math.shares(devs.map((r) => r.value), BWT_BAR);
    const segs = sh.parts.map((p, i) => p > 0 ? `<span class="bw-top-seg" style="flex-grow:${p.toFixed(3)};--c:var(${BWT_PALETTE[i]})" title="${esc(devs[i].name)} · ${sh.labels[i]} %"></span>` : "");
    if (sh.others > 0) segs.push(`<span class="bw-top-seg bw-top-seg-o" style="flex-grow:${sh.others.toFixed(3)}" title="Others · ${sh.othersLabel} %"></span>`);
    bar.hidden = false;
    bar.innerHTML = segs.join("");
    bar.setAttribute("aria-label", "Share of " + BWT_DIRS[d.dir] + ": " +
      devs.slice(0, BWT_BAR).map((r, i) => `${r.name} ${sh.labels[i]} %`).join(", ") + (sh.others > 0 ? `, others ${sh.othersLabel} %` : ""));
    // ranked list
    const focusKey = list.contains(document.activeElement) ? (document.activeElement.dataset.key || "") : "";
    const scroll = list.scrollTop;
    const shown = bwT.all ? devs : devs.slice(0, BWT_TOP);
    const lead = devs[0].value || 1;
    const lbl = TWChart.math.shares(devs.map((r) => r.value), devs.length).labels;
    const now = d.range === "now";
    list.innerHTML = shown.map((r, i) => {
      const color = i < BWT_BAR ? BWT_PALETTE[i] : "--muted";
      const type = BWT_ICON[r.type] ? r.type : "unknown";
      const rel = Math.max(1.5, (r.value / lead) * 100);
      const amount = bwTopAmount(r.value, d);
      const aria = `${i + 1}. ${r.name}${r.zone_name ? ", " + r.zone_name : ""}: ${amount} ${BWT_DIRS[d.dir]}${now ? "" : " " + rw.word}, ${lbl[i]} percent`;
      return `<li><button type="button" class="bw-top-row" data-key="${esc(r.key)}" style="--c:var(${color});--i:${Math.min(i, 12)}" aria-label="${esc(aria)}" aria-describedby="bw-top-tip">
        <span class="bw-top-rank">${i + 1}</span>
        <span class="bw-top-ico" title="${esc(BWT_TYPE[type])}"><svg viewBox="0 0 24 24" aria-hidden="true">${BWT_ICON[type]}</svg></span>
        <span class="bw-top-name"><span class="bw-top-n">${esc(r.name)}</span>${bwTopZone(r)}</span>
        <span class="bw-top-share" aria-hidden="true"><i style="width:${rel.toFixed(1)}%"></i></span>
        <span class="bw-top-amt"><b>${esc(amount)}</b><span class="muted">${lbl[i]} %</span></span>
        ${bwTopSpark(r, color)}
        ${now ? `<span class="bw-top-now"><span class="bw-dn">↓ ${esc(f.bits(r.rate_rx * 8))}</span><span class="bw-up">↑ ${esc(f.bits(r.rate_tx * 8))}</span></span>` : ""}
      </button></li>`;
    }).join("");
    list.classList.toggle("bw-top-now-on", now);
    list.classList.toggle("bw-top-all", bwT.all);
    if (!bwT.entered) {
      bwT.entered = true;
      list.classList.add("bw-top-enter");
      setTimeout(() => list.classList.remove("bw-top-enter"), 900);
    }
    if (bwT.all) list.scrollTop = scroll;
    foot.hidden = false;
    more.hidden = devs.length <= BWT_TOP;
    more.querySelector(".tw-more-label").textContent = bwT.all ? "Show fewer" : "Show all";
    more.querySelector(".tw-more-count").textContent = bwT.all ? "" : `(${devs.length})`;
    more.setAttribute("aria-expanded", bwT.all ? "true" : "false");
    // keep focus / tooltip on the same device across refreshes
    const again = (k) => k && list.querySelector(`.bw-top-row[data-key="${CSS.escape(k)}"]`);
    const fr = again(focusKey);
    if (fr) { fr.focus({ preventScroll: true }); bwTopTip(fr); }
    else bwTopTip(again(bwT.hover) || null);
  }

  function bwTopTip(row) {
    const tip = document.getElementById("bw-top-tip");
    if (!tip) return;
    const d = bwT.data;
    const r = row && d && (d.devices || []).find((x) => x.key === row.dataset.key);
    if (!r) { tip.hidden = true; return; }
    const f = TWChart.fmt;
    const rw = BWT_RANGES[d.range] || BWT_RANGES.now;
    const now = d.range === "now";
    const ident = [r.ip, r.mac, r.vendor].filter(Boolean).map(esc).join(" · ");
    const dests = (r.dests || []).length
      ? `<div class="twc-tip-top">Top destinations: <span class="mono">${(r.dests || []).map(esc).join(", ")}</span></div>` : "";
    const canPanel = r.dev && state.role === "admin";
    tip.innerHTML = `<div class="twc-tip-h">${esc(r.name)}${r.zone_name ? " · " + esc(r.zone_name) : ""}</div>` +
      (now ? "" : `<div class="twc-tip-row"><span>${esc(rw.word.replace(/^in the /, ""))}</span><b class="bw-dn">↓ ${esc(f.bytes(r.rx))}</b><b class="bw-up">↑ ${esc(f.bytes(r.tx))}</b></div>`) +
      `<div class="twc-tip-row"><span>now</span><b class="bw-dn">↓ ${esc(f.bits(r.rate_rx * 8))}</b><b class="bw-up">↑ ${esc(f.bits(r.rate_tx * 8))}</b></div>` +
      `<div class="twc-tip-row"><span>peak</span><b class="bw-dn">↓ ${esc(f.bits(r.peak_rx * 8))}</b><b class="bw-up">↑ ${esc(f.bits(r.peak_tx * 8))}</b></div>` +
      (ident ? `<div class="twc-tip-top mono">${ident}</div>` : "") + dests +
      `<div class="twc-tip-hint">${canPanel ? "Click or Enter: open the device" : "Click or Enter: show it in Clients"}</div>`;
    tip.hidden = false;
    const card = document.getElementById("bw-top-card");
    const cb = card.getBoundingClientRect(), rb = row.getBoundingClientRect();
    const w = tip.offsetWidth, h = tip.offsetHeight;
    let x = rb.left - cb.left + Math.min(rb.width * 0.35, 260);
    x = Math.max(8, Math.min(cb.width - w - 8, x));
    let y = rb.bottom - cb.top + 6;
    if (y + h > cb.height - 4 && rb.top - cb.top - h - 6 > 0) y = rb.top - cb.top - h - 6;
    tip.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
  }

  function bwTopOpen(key) {
    const d = bwT.data;
    const r = d && (d.devices || []).find((x) => x.key === key);
    if (!r || !window.twClients) return;
    if (r.dev && state.role === "admin" && window.twDevices) window.twClients.openDevice(r.dev);
    else window.twClients.filter(r.mac || r.ip || r.name);
  }

  function setBwTab(pane) {
    document.querySelectorAll("#bw-subtabs .fw-subtab").forEach((b) =>
      b.classList.toggle("active", b.dataset.bwPane === pane));
    document.querySelectorAll("#view-bandwidth .fw-pane[data-bw-pane]").forEach((p) => {
      p.hidden = p.dataset.bwPane !== pane;
    });
    if (pane === "interfaces" && state.bwData) renderBandwidth(state.bwData);
    if (pane === "top") bwTopRefresh(true);
    if (pane === "shaping") refreshSqm();
  }
  document.querySelectorAll("#bw-subtabs .fw-subtab").forEach((btn) => {
    btn.addEventListener("click", () => setBwTab(btn.dataset.bwPane));
  });

  async function refreshBandwidth() {
    try {
      const data = await fetchJSON("/api/bandwidth");
      renderBandwidth(data);
    } catch (err) {
      showBanner(true, "Bandwidth stats error: " + err.message);
    }
  }

  const CHART_COLORS = [
    "#4f8cff", "#3fb950", "#d29922", "#f85149", "#bc8cff",
    "#39c5cf", "#db61a2", "#ffa657", "#7ee787", "#a5d6ff",
    "#ff7b72", "#8b949e",
  ];

  function drawResourceChart(canvas, history) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const w = rect.width, h = rect.height;
    ctx.clearRect(0, 0, w, h);

    const padT = 10, padB = 16, padL = 4, padR = 4;
    const pw = w - padL - padR;
    const ph = h - padT - padB;
    const n = history.length;
    if (n < 2) {
      ctx.fillStyle = cssVar("--muted", "#8b949e");
      ctx.font = "11px sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("Collecting samples…", w / 2, h / 2);
      return;
    }

    ctx.font = "10px sans-serif";
    ctx.textAlign = "left";
    for (let i = 0; i <= 4; i++) {
      const y = padT + (ph * i) / 4;
      ctx.strokeStyle = hexToRgba(cssVar("--text", "#e6edf3"), 0.06);
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 4]);
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + pw, y);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = hexToRgba(cssVar("--muted", "#8b949e"), 0.8);
      ctx.fillText(String(Math.round(100 - i * 25)) + "%", padL + 2, y - 3);
    }

    ctx.textAlign = "center";
    const steps = Math.min(5, n);
    for (let i = 0; i < steps; i++) {
      const idx = Math.round((i * (n - 1)) / (steps - 1));
      const t = new Date(history[idx][0] * 1000);
      const label = `${String(t.getHours()).padStart(2, "0")}:${String(t.getMinutes()).padStart(2, "0")}:${String(t.getSeconds()).padStart(2, "0")}`;
      ctx.fillStyle = hexToRgba(cssVar("--muted", "#8b949e"), 0.9);
      ctx.fillText(label, padL + (pw * idx) / (n - 1), padT + ph + 11);
    }

    function drawSeries(series, color) {
      const plot = smoothSeries(series, smoothPasses(n, pw));
      const pts = [];
      for (let i = 0; i < n; i++) {
        const x = padL + (pw * i) / (n - 1);
        const y = padT + ph * Math.max(0, Math.min(1, 1 - plot[i] / 100));
        pts.push([x, y]);
      }
      const grad = ctx.createLinearGradient(0, padT, 0, padT + ph);
      grad.addColorStop(0, hexToRgba(color, 0.34));
      grad.addColorStop(1, hexToRgba(color, 0.02));
      ctx.beginPath();
      smoothCurvePath(ctx, pts);
      ctx.lineTo(padL + pw, padT + ph);
      ctx.lineTo(padL, padT + ph);
      ctx.closePath();
      ctx.fillStyle = grad;
      ctx.fill();
      ctx.save();
      ctx.beginPath();
      smoothCurvePath(ctx, pts);
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.shadowColor = hexToRgba(color, 0.45);
      ctx.shadowBlur = 6;
      ctx.stroke();
      ctx.restore();
      // Glowing head dot riding the latest sample.
      const lp2 = pts[pts.length - 1];
      if (lp2) {
        ctx.save();
        ctx.beginPath();
        ctx.arc(lp2[0], lp2[1], 3, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.shadowColor = color;
        ctx.shadowBlur = 8;
        ctx.fill();
        ctx.restore();
      }
    }

    const resCpu = cssVar("--amber", "#d29922");
    const resMem = cssVar("--accent", "#4f8cff");
    drawSeries(history.map((s) => s[1]), resCpu);
    drawSeries(history.map((s) => s[2]), resMem);

  }

  function drawLatencyChart(canvas, history, baselineMs, maxOverride) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const w = rect.width, h = rect.height;
    ctx.clearRect(0, 0, w, h);

    const padT = 10, padB = 16, padL = 4, padR = 4;
    const pw = w - padL - padR;
    const ph = h - padT - padB;
    const n = history.length;
    if (n < 2) {
      ctx.fillStyle = cssVar("--muted", "#8b949e");
      ctx.font = "11px sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("Collecting samples…", w / 2, h / 2);
      return;
    }

    let maxMs = (typeof maxOverride === "number" && maxOverride > 0) ? maxOverride : 1;
    if (!(typeof maxOverride === "number" && maxOverride > 0)) {
      for (const s of history) {
        if (s[2] > maxMs) maxMs = s[2];
      }
      maxMs *= 1.15;
    }
    ctx.font = "10px sans-serif";
    ctx.textAlign = "left";
    for (let i = 0; i <= 3; i++) {
      const y = padT + (ph * i) / 3;
      ctx.strokeStyle = hexToRgba(cssVar("--text", "#e6edf3"), 0.06);
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 4]);
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + pw, y);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = hexToRgba(cssVar("--muted", "#8b949e"), 0.8);
      const v = maxMs * (1 - i / 3);
      ctx.fillText(v >= 100 ? Math.round(v) + "ms" : v.toFixed(1), padL + 2, y - 3);
    }

    ctx.textAlign = "center";
    const steps = Math.min(5, n);
    for (let i = 0; i < steps; i++) {

      const idx = Math.round((i * (n - 1)) / (steps - 1));
      const t = new Date(history[idx][0] * 1000);
      const label = `${String(t.getHours()).padStart(2, "0")}:${String(t.getMinutes()).padStart(2, "0")}`;
      ctx.fillStyle = hexToRgba(cssVar("--muted", "#8b949e"), 0.8);
      ctx.fillText(label, padL + (pw * idx) / (n - 1), padT + ph + 11);
    }

    function yFor(ms) {
      return padT + ph * Math.max(0, Math.min(1, 1 - ms / maxMs));
    }

    function drawSeries(col, color, filled) {
      const pts = [];
      for (let i = 0; i < n; i++) {
        pts.push([padL + (pw * i) / (n - 1), yFor(history[i][col])]);
      }
      if (filled) {
        const grad = ctx.createLinearGradient(0, padT, 0, padT + ph);
        grad.addColorStop(0, hexToRgba(color, 0.26));
        grad.addColorStop(1, hexToRgba(color, 0.01));
        ctx.beginPath();
        smoothCurvePath(ctx, pts);
        ctx.lineTo(padL + pw, padT + ph);
        ctx.lineTo(padL, padT + ph);
        ctx.closePath();
        ctx.fillStyle = grad;
        ctx.fill();
      }
      ctx.save();
      ctx.beginPath();
      smoothCurvePath(ctx, pts);
      ctx.strokeStyle = color;
      ctx.lineWidth = 2;
      ctx.lineJoin = "round";
      ctx.lineCap = "round";
      ctx.shadowColor = hexToRgba(color, 0.45);
      ctx.shadowBlur = 6;
      ctx.stroke();
      ctx.restore();
      // Head dot on the filled (avg) series.
      if (filled) {
        const lp = pts[pts.length - 1];
        if (lp) {
          ctx.save();
          ctx.beginPath();
          ctx.arc(lp[0], lp[1], 3, 0, Math.PI * 2);
          ctx.fillStyle = color;
          ctx.shadowColor = color;
          ctx.shadowBlur = 8;
          ctx.fill();
          ctx.restore();
        }
      }
    }

    const latMax = cssVar("--red", "#f85149");
    const latAvg = cssVar("--accent", "#4f8cff");
    drawSeries(2, hexToRgba(latMax, 0.6), false);
    drawSeries(1, latAvg, true);

    if (baselineMs > 0 && baselineMs < maxMs) {
      const by = yFor(baselineMs);
      ctx.save();
      ctx.setLineDash([4, 4]);
      ctx.strokeStyle = hexToRgba(cssVar("--green", "#3fb950"), 0.7);
      ctx.lineWidth = 1;
      ctx.beginPath();
      ctx.moveTo(padL, by);
      ctx.lineTo(padL + pw, by);
      ctx.stroke();
      ctx.restore();
    }

  }

  function drawJitterChart(canvas, history, maxOverride) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    const w = rect.width, h = rect.height;
    ctx.clearRect(0, 0, w, h);

    const padT = 10, padB = 16, padL = 4, padR = 4;
    const pw = w - padL - padR;
    const ph = h - padT - padB;
    const pts = history.filter((s) => s.length > 3 && s[3] > 0);
    const n = pts.length;
    if (n < 2) {
      ctx.fillStyle = cssVar("--muted", "#8b949e");
      ctx.font = "11px sans-serif";
      ctx.textAlign = "center";
      ctx.fillText("Collecting samples…", w / 2, h / 2);
      return;
    }

    let maxMs = (typeof maxOverride === "number" && maxOverride > 0) ? maxOverride : 0.5;
    if (!(typeof maxOverride === "number" && maxOverride > 0)) {
      for (const s of pts) {
        if (s[3] > maxMs) maxMs = s[3];
      }
      maxMs *= 1.15;
    }

    ctx.font = "10px sans-serif";
    ctx.textAlign = "left";
    for (let i = 0; i <= 3; i++) {
      const y = padT + (ph * i) / 3;
      ctx.strokeStyle = hexToRgba(cssVar("--text", "#e6edf3"), 0.06);
      ctx.lineWidth = 1;
      ctx.setLineDash([3, 4]);
      ctx.beginPath();
      ctx.moveTo(padL, y);
      ctx.lineTo(padL + pw, y);
      ctx.stroke();
      ctx.setLineDash([]);
      ctx.fillStyle = hexToRgba(cssVar("--muted", "#8b949e"), 0.8);
      const v = maxMs * (1 - i / 3);
      ctx.fillText(v >= 100 ? Math.round(v) + "ms" : v.toFixed(1), padL + 2, y - 3);
    }

    ctx.textAlign = "center";
    const steps = Math.min(5, n);
    for (let i = 0; i < steps; i++) {
      const idx = Math.round((i * (n - 1)) / (steps - 1));
      const t = new Date(pts[idx][0] * 1000);
      const label = `${String(t.getHours()).padStart(2, "0")}:${String(t.getMinutes()).padStart(2, "0")}`;
      ctx.fillStyle = hexToRgba(cssVar("--muted", "#8b949e"), 0.8);
      ctx.fillText(label, padL + (pw * idx) / (n - 1), padT + ph + 11);
    }

    const jitColor = cssVar("--amber", "#d29922");
    const curvePts = pts.map((s, i) => [
      padL + (pw * i) / (n - 1),
      padT + ph * Math.max(0, Math.min(1, 1 - s[3] / maxMs)),
    ]);
    const grad = ctx.createLinearGradient(0, padT, 0, padT + ph);
    grad.addColorStop(0, hexToRgba(jitColor, 0.34));
    grad.addColorStop(1, hexToRgba(jitColor, 0.02));
    ctx.beginPath();
    smoothCurvePath(ctx, curvePts);
    ctx.lineTo(padL + pw, padT + ph);
    ctx.lineTo(padL, padT + ph);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();
    ctx.save();
    ctx.beginPath();
    smoothCurvePath(ctx, curvePts);
    ctx.strokeStyle = jitColor;
    ctx.lineWidth = 2;
    ctx.lineJoin = "round";
    ctx.lineCap = "round";
    ctx.shadowColor = hexToRgba(jitColor, 0.45);
    ctx.shadowBlur = 6;
    ctx.stroke();
    ctx.restore();
    // Head dot on the latest sample.
    const jp = curvePts[curvePts.length - 1];
    if (jp) {
      ctx.save();
      ctx.beginPath();
      ctx.arc(jp[0], jp[1], 3, 0, Math.PI * 2);
      ctx.fillStyle = jitColor;
      ctx.shadowColor = jitColor;
      ctx.shadowBlur = 8;
      ctx.fill();
      ctx.restore();
    }
  }

  const PIE_SPACING = 0.06;
  const PIE_EASE = 7;
  const PIE_SPIN_RATE = 8;
  const donutStates = new WeakMap();
  let pieTip = null;

  function pieTipEl() {
    if (!pieTip) {
      pieTip = document.createElement("div");
      pieTip.className = "pie-tip";
      document.body.appendChild(pieTip);
    }
    return pieTip;
  }
  function showPieTip(e, slice, total, bytes) {
    const tip = pieTipEl();
    const pct = total ? Math.round((slice.value / total) * 100) : 0;
    const val = bytes ? formatBytes(slice.value) : formatNumber(slice.value);
    tip.innerHTML = `<span class="pie-tip-dot" style="background:${slice.color};box-shadow:0 0 8px ${slice.color}"></span><b>${esc(slice.label)}</b><span class="pie-tip-val">${val} · ${pct}%</span>`;
    tip.style.display = "block";
    tip.style.left = (e.clientX + 16) + "px";
    tip.style.top = (e.clientY + 16) + "px";
    tip.style.setProperty("--tip-accent", slice.color);
  }
  function hidePieTip() {
    if (pieTip) pieTip.style.display = "none";
  }

  function shadeColor(hex, amt) {
    const n = parseInt(hex.slice(1), 16);
    const r = Math.min(255, Math.max(0, (n >> 16) + amt));
    const g = Math.min(255, Math.max(0, ((n >> 8) & 0xff) + amt));
    const b = Math.min(255, Math.max(0, (n & 0xff) + amt));
    return `rgb(${r},${g},${b})`;
  }

  /* ── Donut colour model ────────────────────────────────────────────────
     The categorical donuts (Query Types, Attacks by Country) used to pull
     from CHART_COLORS, a 12-entry rainbow — six unrelated hues in one 200px
     donut read as noise. They now use an analogous ramp generated from the
     active theme's --accent: a ±60° hue sweep at a fixed saturation and
     lightness, so slices stay distinguishable while sharing one colour
     family, and the ramp re-derives itself for every theme.
     CHART_COLORS is deliberately left untouched for the line/area charts. */
  function hexToHsl(hex) {
    const h = hex.replace("#", "");
    const r = parseInt(h.slice(0, 2), 16) / 255;
    const g = parseInt(h.slice(2, 4), 16) / 255;
    const b = parseInt(h.slice(4, 6), 16) / 255;
    const max = Math.max(r, g, b), min = Math.min(r, g, b);
    const l = (max + min) / 2;
    let s = 0, hue = 0;
    if (max !== min) {
      const d = max - min;
      s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
      if (max === r) hue = ((g - b) / d + (g < b ? 6 : 0));
      else if (max === g) hue = (b - r) / d + 2;
      else hue = (r - g) / d + 4;
      hue *= 60;
    }
    return { h: hue, s: s * 100, l: l * 100 };
  }

  function hslToHex(h, s, l) {
    h = ((h % 360) + 360) % 360;
    s = Math.min(100, Math.max(0, s)) / 100;
    l = Math.min(100, Math.max(0, l)) / 100;
    const c = (1 - Math.abs(2 * l - 1)) * s;
    const x = c * (1 - Math.abs(((h / 60) % 2) - 1));
    const m = l - c / 2;
    let rgb;
    if (h < 60) rgb = [c, x, 0];
    else if (h < 120) rgb = [x, c, 0];
    else if (h < 180) rgb = [0, c, x];
    else if (h < 240) rgb = [0, x, c];
    else if (h < 300) rgb = [x, 0, c];
    else rgb = [c, 0, x];
    const to = (v) => Math.round((v + m) * 255).toString(16).padStart(2, "0");
    return `#${to(rgb[0])}${to(rgb[1])}${to(rgb[2])}`;
  }

  // Full-strength resting colour; hovering adds glow + thickness instead,
  // which is what makes the focused slice read as "lit up".
  function softenHex(hex, factor) {
    const c = hexToHsl(hex);
    return hslToHex(c.h, c.s * (factor == null ? 1.0 : factor), c.l);
  }

  /* Two-slice donuts whose categories carry no ok/bad meaning (IPv4 vs IPv6,
     Down vs Up) previously paired the theme --accent with a hardcoded colour
     (#39c5cf / --amber). That collided badly: the IPv4/IPv6 pair was within
     40° of hue in 10 of the 12 built-in themes — 2° apart on Cyberpunk and 9°
     on Nord, i.e. visually identical. Deriving both ends from the accent with
     an explicit separation guarantees they can never converge. */
  function donutDuo(sep) {
    const base = hexToHsl(cssVar("--accent", "#4f8cff"));
    const isLight = document.body.classList.contains("light-theme");
    const sat = Math.min(78, Math.max(50, base.s));
    const lit = isLight ? 46 : 60;
    return [
      hslToHex(base.h, sat, lit),
      hslToHex(base.h + (sep || 150), sat - 4, lit + (isLight ? 10 : 9)),
    ];
  }

  /* Categorical donuts that share one analogous ramp collapse when the theme
     accent is itself green/teal (A vs AAAA were two greens). Spread the hues
     across most of the wheel but keep saturation/lightness in one family so it
     still reads as a designed chart rather than a rainbow. */
  const DONUT_HUE_SPAN = 300;
  function donutRamp(n) {
    const base = hexToHsl(cssVar("--accent", "#4f8cff"));
    const isLight = document.body.classList.contains("light-theme");
    const sat = Math.min(74, Math.max(48, base.s));
    const lit = isLight ? 44 : 61;
    const step = n > 1 ? DONUT_HUE_SPAN / (n - 1) : 0;
    const out = [];
    for (let i = 0; i < n; i++) {
      const hue = base.h - DONUT_HUE_SPAN / 2 + step * i;
      // Alternate lightness and saturation so neighbours separate even where
      // the hue delta is small.
      out.push(hslToHex(hue, sat - (i % 2) * 9, lit + (i % 2 ? (isLight ? 9 : 8) : 0)));
    }
    return out;
  }

  function donutGeometry(rect, shownCount) {
    const w = rect.width, h = rect.height;
    const legendRows = shownCount * 13;
    const legendGap = 12;
    // Size the ring from the space left after the legend, then centre the
    // ring + legend as one block so tall bento tiles don't strand the legend
    // at the bottom with a huge gap above it.
    const availH = h - legendRows - legendGap;
    const donutR = Math.max(16, Math.min(w / 2 - 10, availH / 2 - 6, 78));
    // Thinner ring (0.60 → 0.67) reads as a chart rather than a pie wedge.
    const innerR = Math.max(8, donutR * 0.67);
    const thickness = donutR - innerR;
    const groupH = donutR * 2 + legendGap + legendRows;
    const top = Math.max(0, (h - groupH) / 2);
    const cx = w / 2;
    const cy = top + donutR;
    return {
      cx, cy, donutR, innerR, thickness,
      midR: innerR + thickness / 2,
      legendTop: top + donutR * 2 + legendGap,
    };
  }

  function donutState(canvas) {
    let st = donutStates.get(canvas);
    if (!st) {
      st = {
        shown: [],
        total: 0,
        center: "",
        totalLabel: "",
        target: [],
        current: [],
        spin: 0,
        raf: 0,
        last: 0,
        hover: -1,
        wasVisible: false,
      };
      canvas.addEventListener("mousemove", (e) => donutHoverMove(canvas, st, e));
      canvas.addEventListener("mouseleave", () => {
        st.hover = -1;
        hidePieTip();
        if (st.total > 0) donutDraw(canvas, st);
      });
      donutStates.set(canvas, st);
    }
    return st;
  }

  function donutDraw(canvas, st) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    if (rect.width < 10 || rect.height < 10) return;
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, rect.width, rect.height);

    if (!st.total) {
      ctx.fillStyle = cssVar("--muted", "#8b949e");
      ctx.font = "11px sans-serif";
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.fillText("No data yet", rect.width / 2, rect.height / 2);
      return;
    }

    const g = donutGeometry(rect, st.shown.length);
    const spacing = st.shown.length > 1 ? PIE_SPACING : 0;
    let acc = 0;
    const arcs = st.shown.map((s, i) => {
      const a = st.current[i] != null ? st.current[i] : 0;
      const half = Math.min(spacing / 2, a * 0.25);
      const arc = { from: acc + half, to: acc + a - half, s };
      acc += a;
      return arc;
    });

    const start = -Math.PI / 2 + st.spin;

    // --- Track ring (dark background) ---
    ctx.beginPath();
    ctx.arc(g.cx, g.cy, g.midR, 0, Math.PI * 2);
    ctx.strokeStyle = hexToRgba(cssVar("--border", "#2d333b"), 0.9);
    ctx.lineWidth = g.thickness;
    ctx.lineCap = "butt";
    ctx.stroke();

    // --- Main segment arcs ---
    // Each segment is drawn as: soft outer glow → gradient body → inner
    // highlight. When any slice is hovered the others drop to 34% alpha and
    // lose their glow, so the focused slice is the only lit element.
    ctx.lineCap = "round";
    const hovering = st.hover !== -1;
    arcs.forEach((arc, i) => {
      const hot = st.hover === i;
      const dim = hovering && !hot;
      if (arc.to <= arc.from) return;

      const baseColor = hot ? arc.s.color : softenHex(arc.s.color);
      const mid = start + (arc.from + arc.to) / 2;

      ctx.save();
      ctx.globalAlpha = dim ? 0.34 : 1;

      // Depth: bright toward the inner edge, deeper at the outer edge.
      const grad = ctx.createLinearGradient(
        g.cx + Math.cos(mid) * g.innerR, g.cy + Math.sin(mid) * g.innerR,
        g.cx + Math.cos(mid) * g.donutR, g.cy + Math.sin(mid) * g.donutR
      );
      grad.addColorStop(0, shadeColor(baseColor, hot ? 36 : 26));
      grad.addColorStop(1, shadeColor(baseColor, hot ? -12 : -30));

      if (!dim) {
        ctx.shadowColor = hexToRgba(arc.s.color, hot ? 0.7 : 0.32);
        ctx.shadowBlur = hot ? 14 : 5;
      }
      ctx.beginPath();
      ctx.arc(g.cx, g.cy, g.midR, start + arc.from, start + arc.to);
      ctx.strokeStyle = grad;
      ctx.lineWidth = hot ? g.thickness + 5 : g.thickness;
      ctx.stroke();
      ctx.restore();

      // Inner highlight — bright thin arc near inner edge
      ctx.save();
      ctx.globalAlpha = dim ? 0.1 : (hot ? 0.5 : 0.2);
      ctx.beginPath();
      ctx.arc(g.cx, g.cy, g.innerR + 2, start + arc.from + 0.04, start + arc.to - 0.04);
      ctx.strokeStyle = shadeColor(arc.s.color, 60);
      ctx.lineWidth = 1.5;
      ctx.lineCap = "round";
      ctx.stroke();
      ctx.restore();
    });

    // --- Center gradient circle ---
    const cGrad = ctx.createRadialGradient(g.cx, g.cy - 4, 2, g.cx, g.cy, g.innerR - 2);
    const topColor = st.shown[st.hover >= 0 ? st.hover : 0]?.color || cssVar("--accent", "#4f8cff");
    cGrad.addColorStop(0, hexToRgba(topColor, 0.12));
    cGrad.addColorStop(1, hexToRgba(topColor, 0.02));
    ctx.beginPath();
    ctx.arc(g.cx, g.cy, g.innerR - 2, 0, Math.PI * 2);
    ctx.fillStyle = cGrad;
    ctx.fill();

    // --- Center KPI ---
    // A fitted headline sits in the hole (total queries, % blocked, …) and
    // switches to the hovered slice so the ring and the number agree.
    let big = st.centerBig || "";
    let sub = st.centerSub || "";
    let bigColor = cssVar("--text", "#e6edf3");
    if (st.hover >= 0 && st.hover < st.shown.length) {
      const s = st.shown[st.hover];
      big = Math.round((s.value / st.total) * 100) + "%";
      sub = s.label;
      bigColor = s.color;
    }
    if (big) {
      const maxW = Math.max(26, g.innerR * 1.5);
      const family = "system-ui, -apple-system, 'Segoe UI', sans-serif";
      let fs = Math.min(25, g.innerR * 0.72);
      ctx.textAlign = "center";
      ctx.textBaseline = "middle";
      ctx.font = `700 ${fs}px ${family}`;
      while (fs > 9 && ctx.measureText(big).width > maxW) {
        fs -= 1;
        ctx.font = `700 ${fs}px ${family}`;
      }
      ctx.fillStyle = bigColor;
      ctx.fillText(big, g.cx, g.cy - (sub ? 6 : 0));
      if (sub) {
        let sf = 10;
        const subText = sub.length > 18 ? sub.slice(0, 16) + "…" : sub;
        ctx.font = `600 ${sf}px ${family}`;
        while (sf > 7 && ctx.measureText(subText).width > maxW + 10) {
          sf -= 1;
          ctx.font = `600 ${sf}px ${family}`;
        }
        ctx.fillStyle = hexToRgba(cssVar("--muted", "#8b949e"), 0.95);
        ctx.fillText(subText.toUpperCase(), g.cx, g.cy + 11);
      }
    }

    // --- Legend ---
    const ly0 = g.legendTop + 9;
    ctx.font = "11px sans-serif";
    const legDim = hexToRgba(cssVar("--muted", "#8b949e"), 0.35);
    st.shown.forEach((s, i) => {
      const ly = ly0 + i * 13;
      const dim = st.hover !== -1 && st.hover !== i;
      const dotAlpha = dim ? 0.3 : 1;
      // Rounded dot
      ctx.save();
      ctx.shadowBlur = dim ? 0 : (st.hover === i ? 12 : 7);
      ctx.shadowColor = s.color;
      ctx.beginPath();
      ctx.arc(rect.width / 2 - 99, ly - 3, 4, 0, Math.PI * 2);
      ctx.fillStyle = hexToRgba(s.color, dotAlpha);
      ctx.fill();
      ctx.restore();
      // Label
      ctx.fillStyle = dim ? hexToRgba(cssVar("--text", "#e6edf3"), 0.35) : cssVar("--text", "#e6edf3");
      ctx.textAlign = "left";
      const label = s.label.length > 16 ? s.label.slice(0, 14) + "…" : s.label;
      ctx.fillText(label, rect.width / 2 - 90, ly);
      // Percentage
      ctx.fillStyle = dim ? hexToRgba(cssVar("--muted", "#8b949e"), 0.35) : hexToRgba(s.color, 0.78);
      ctx.textAlign = "right";
      ctx.font = "bold 11px sans-serif";
      ctx.fillText(Math.round((s.value / st.total) * 100) + "%", rect.width / 2 + 100, ly);
      ctx.font = "11px sans-serif";
    });
  }

  function donutTick(canvas, st, t) {
    st.raf = 0;
    const dt = st.last ? Math.min((t - st.last) / 1000, 0.1) : 0.016;
    st.last = t;
    if (st.spin > 0) st.spin = Math.max(0, st.spin - dt * PIE_SPIN_RATE);
    let animating = st.spin > 0;
    for (let i = 0; i < st.target.length; i++) {
      const cur = st.current[i] != null ? st.current[i] : 0;
      const tgt = st.target[i];
      if (Math.abs(tgt - cur) > 0.0006) {
        st.current[i] = cur + (tgt - cur) * Math.min(1, dt * PIE_EASE);
        animating = true;
      } else {
        st.current[i] = tgt;
      }
    }
    st.current.length = st.target.length;
    donutDraw(canvas, st);
    if (animating) st.raf = requestAnimationFrame((tt) => donutTick(canvas, st, tt));
  }

  function donutHoverMove(canvas, st, e) {
    const rect = canvas.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    let idx = -1;
    if (st.total > 0 && rect.width >= 10) {
      const g = donutGeometry(rect, st.shown.length);
      const dist = Math.hypot(x - g.cx, y - g.cy);
      if (dist >= g.innerR - 2 && dist <= g.donutR + 8) {
        const a = (Math.atan2(y - g.cy, x - g.cx) + Math.PI * 2) % (Math.PI * 2);
        const start = ((-Math.PI / 2 + st.spin) % (Math.PI * 2) + Math.PI * 2) % (Math.PI * 2);
        const rel = (a - start + Math.PI * 2) % (Math.PI * 2);
        const spacing = st.shown.length > 1 ? PIE_SPACING : 0;
        let acc = 0;
        for (let i = 0; i < st.shown.length; i++) {
          const len = st.current[i] || 0;
          const half = Math.min(spacing / 2, len * 0.25);
          if (rel >= acc + half && rel <= acc + len - half) { idx = i; break; }
          acc += len;
        }
      }
    }
    if (idx !== st.hover) {
      st.hover = idx;
      if (st.total > 0) donutDraw(canvas, st);
    }
    if (idx >= 0) {
      showPieTip(e, st.shown[idx], st.total, !!st.totalLabel);
    } else {
      hidePieTip();
    }
  }

  function drawDonut(canvas, slices, centerLabel, totalLabel) {
    const rect = canvas.getBoundingClientRect();
    const visNow = rect.width >= 10 && rect.height >= 10;

    const items = (slices || []).filter((s) => s && s.value > 0);
    const total = items.reduce((n, s) => n + s.value, 0);
    let shown = [];
    if (total > 0) {
      const MAX_LEGEND = 5;
      // Slices under 0.5% render as a hairline arc and a "0%" legend row;
      // fold them into Other up front so neither the ring nor the legend
      // carries noise.
      const meaningful = [];
      let tiny = 0;
      items.forEach((s) => {
        if (s.value / total < 0.005) tiny += s.value;
        else meaningful.push(s);
      });
      shown = meaningful.slice(0, MAX_LEGEND);
      tiny += meaningful.slice(MAX_LEGEND).reduce((n, s) => n + s.value, 0);
      if (tiny / total >= 0.005) {
        shown.push({
          label: "Other",
          value: tiny,
          color: cssVar("--muted", "#8b949e"),
        });
      }
    }

    // Centre headline: "52% blocked" -> big "52%", caption "blocked".
    const parts = (centerLabel || "").trim().match(/^([\d.,]+\s*%?)\s+(.+)$/);
    const centerBig = parts ? parts[1].replace(/\s+/g, "") : (centerLabel || "").trim();
    const centerSub = parts ? parts[2] : "";

    // Screen-reader summary, since a canvas has no accessible content.
    const tileEl = canvas.closest(".ovb-tile");
    const tileTitleEl = tileEl ? tileEl.querySelector(".ovb-tile-title") : null;
    const cardEl = canvas.closest(".card");
    const cardH2 = cardEl ? cardEl.querySelector(".card-head h2") : null;
    const cardTitle = tileTitleEl
      ? (tileTitleEl.firstChild && tileTitleEl.firstChild.textContent || "").trim()
      : cardH2 ? cardH2.textContent.trim() : "";
    canvas.setAttribute("role", "img");
    canvas.setAttribute(
      "aria-label",
      total
        ? `${cardTitle || "Chart"}: ` +
          shown.map((s) => `${s.label} ${Math.round((s.value / total) * 100)}%`).join(", ")
        : `${cardTitle || "Chart"}: no data yet`
    );

    const st = donutState(canvas);
    st.shown = shown;
    st.total = total;
    st.center = centerLabel || "";
    st.centerBig = centerBig;
    st.centerSub = centerSub;
    st.totalLabel = totalLabel || "";
    st.target = shown.map((s) => (s.value / total) * Math.PI * 2);

    if (visNow && !st.wasVisible) {
      st.wasVisible = true;
      st.current = st.target.map(() => 0);
      st.spin = Math.PI * 2;
    }
    st.wasVisible = visNow;

    if (!st.total) {
      if (st.raf) { cancelAnimationFrame(st.raf); st.raf = 0; }
      donutDraw(canvas, st);
      return;
    }
    if (!st.raf) {
      st.last = performance.now();
      st.raf = requestAnimationFrame((t) => donutTick(canvas, st, t));
    }
  }

  function mergeInterfaceHistory(interfaces) {
    const byTs = new Map();
    for (const iface of interfaces || []) {
      for (const s of iface.history || []) {
        const cur = byTs.get(s[0]);
        if (cur) {
          cur[1] += s[1];
          cur[2] += s[2];
        } else {
          byTs.set(s[0], [s[0], s[1], s[2]]);
        }
      }
    }
    return [...byTs.values()].sort((a, b) => a[0] - b[0]);
  }

  // The eight overview donuts sit below the fold. Redrawing them every poll
  // while they are scrolled out of sight was the single biggest cost on the
  // page, so they are gated on visibility and catch up when scrolled back to.
  const ovChartVisible = new WeakMap();
  const ovChartPending = new WeakMap();
  let ovChartIO = null;
  function ovWatchChart(canvas) {
    if (!canvas || ovChartVisible.has(canvas)) return;
    ovChartVisible.set(canvas, true);
    if (typeof IntersectionObserver === "undefined") return;
    if (!ovChartIO) {
      ovChartIO = new IntersectionObserver((entries) => {
        for (const e of entries) {
          ovChartVisible.set(e.target, e.isIntersecting);
          if (!e.isIntersecting) continue;
          const pending = ovChartPending.get(e.target);
          if (pending) { ovChartPending.delete(e.target); pending(); }
        }
      }, { rootMargin: "150px" });
    }
    ovChartIO.observe(canvas);
  }

  function ovPie(canvas, slices, centerLabel, totalLabel) {
    if (!canvas) return;
    ovWatchChart(canvas);
    const draw = () => requestAnimationFrame(
      () => drawDonut(canvas, slices, centerLabel, totalLabel));
    if (ovChartVisible.get(canvas) === false) ovChartPending.set(canvas, draw);
    else draw();
  }

  function ovSpark(vals) {
    const clean = (vals || []).map((v) => Number(v) || 0);
    if (clean.length < 2) return "";
    const w = 200, h = 32, pad = 3;
    // Robust scale: a single outlier (one latency spike) shouldn't flatten the
    // whole sparkline. Clip at ~p95 + headroom.
    const sorted = [...clean].sort((a, b) => a - b);
    const p95 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
    const max = Math.min(Math.max(...clean), Math.max(p95 * 1.25, 1));
    const min = Math.min(...clean);
    const span = max - min || 1;
    const capVal = (v) => Math.min(v, max);
    const pts = clean.map((v, i) => [
      (i / (clean.length - 1)) * w,
      h - pad - ((capVal(v) - min) / span) * (h - pad * 2),
    ]);
    const d = pts.map((p, i) => `${i ? "L" : "M"}${p[0].toFixed(1)} ${p[1].toFixed(1)}`).join(" ");
    const area = `${d} L${w} ${h} L0 ${h} Z`;
    const last = pts[pts.length - 1];
    return `<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none" role="img" aria-label="trend">` +
      `<path class="s-area" d="${area}"/>` +
      `<path class="s-line" d="${d}"/>` +
      `<circle class="s-dot" cx="${last[0].toFixed(1)}" cy="${last[1].toFixed(1)}" r="2.2"/></svg>`;
  }

  function renderOverview(d) {
    state.ovData = d;
    const sys = d.sys || {};
    const usage = sys.usage || {};
    const mem = sys.mem || {};
    const disk = sys.disk || {};
    const bw = d.bw || {};
    const dns = d.dns || {};
    const sec = d.sec || {};
    const fw = d.fw || {};

    els.ovCpu.textContent = (usage.cpu_pct != null ? Math.round(usage.cpu_pct) : "—") + "%";
    els.ovCpu.title = "Load: " + ((sys.load || []).map((x) => x.toFixed(2)).join(" / ") || "—");
    els.ovMem.textContent = usage.mem_pct != null
      ? Math.round(usage.mem_pct) + "%"
      : (mem.total ? Math.round(mem.used / mem.total * 100) + "%" : "—");
    els.ovMem.title = mem.total ? `${formatBytes(mem.used)} / ${formatBytes(mem.total)}` : "";
    els.ovDisk.textContent = usage.disk_pct != null
      ? Math.round(usage.disk_pct) + "%"
      : (disk.total ? Math.round(disk.used / disk.total * 100) + "%" : "—");
    els.ovDisk.title = disk.total ? `${formatBytes(disk.used)} / ${formatBytes(disk.total)}` : "";
    els.ovUptime.textContent = formatUptime(sys.uptime);
    const ovLeases = d.leases || [];
    els.ovClients.textContent = formatNumber(ovLeases.filter((l) => l.online).length);
    const dhcpKnownEl = document.getElementById("ov-dhcp-known");
    if (dhcpKnownEl) {
      dhcpKnownEl.textContent = formatNumber(ovLeases.length);
      dhcpKnownEl.title = `${ovLeases.length} known DHCP leases`;
    }
    els.ovFwBlocks.textContent = formatNumber((fw.traffic || {}).block || 0);
    els.ovAttacks.textContent = (sec.stats || {}).hits_1m != null
      ? `${formatNumber((sec.stats || {}).hits_1m)} / min`
      : "—";

    const lat = sys.latency || {};
    const fmtMs = (v) => (v == null ? "—" : v >= 100 ? Math.round(v) + " ms" : v.toFixed(1) + " ms");
    els.ovLatNow.textContent = fmtMs(lat.current_ms);
    els.ovLatNow.title = lat.target
      ? `Ping to ${lat.target} | batch max: ${fmtMs(lat.current_max_ms)} | 24h baseline: ${fmtMs(lat.baseline_ms)}`
      : "";
    const peak = lat.peak_1h_ms || 0;
    const base = lat.baseline_ms || 0;
    els.ovLatPeak.textContent = fmtMs(peak > 0 ? peak : null);
    els.ovLatPeak.title =
      base > 0 && peak > base * 2
        ? `Spike detected: ${Math.round((peak / base - 1) * 100)}% above 24h baseline`
        : "Highest single ping in the last hour";
    els.ovLatPeak.style.color = base > 0 && peak > base * 2 ? cssVar("--red", "#f85149") : "";
    els.ovLatLoss.textContent = lat.loss_1h_pct != null ? lat.loss_1h_pct + "%" : "—";
    els.ovLatLoss.title = "Average packet loss over the last hour";
    els.ovLatJitter.textContent = fmtMs(lat.jitter_ms);
    els.ovLatJitter.title = "Mean deviation of recent ping batches (last 10 min)";

    const wan = sys.wan || {};
    els.ovWanIp.textContent = wan.ipv4 || "—";
    els.ovWanIp.title = wan.ifname
      ? `${wan.ifname}${(wan.ipv6 || [])[0] ? " · v6: " + wan.ipv6[0] : ""}`
      : "no default route";

    const netSpark = document.getElementById("ov-net-spark");
    if (netSpark) netSpark.innerHTML = ovSpark((d.latHistory || []).map((r) => r[1]));

    const netTrend = document.getElementById("ov-net-trend");
    if (netTrend) {
      if (lat.current_ms == null) {
        netTrend.hidden = true;
      } else {
        netTrend.hidden = false;
        if (lat.loss_1h_pct > 1) {
          netTrend.textContent = `${lat.loss_1h_pct}% loss`;
          netTrend.className = "ov-mon-trend t-hot";
          netTrend.title = "Packet loss over the last hour is elevated";
        } else if (lat.baseline_ms > 0 && lat.current_ms > lat.baseline_ms * 1.5) {
          netTrend.textContent = `▲ ${(lat.current_ms / lat.baseline_ms).toFixed(1)}× baseline`;
          netTrend.className = "ov-mon-trend t-hot";
          netTrend.title = `Current ${fmtMs(lat.current_ms)} vs 24h baseline ${fmtMs(lat.baseline_ms)}`;
        } else if (lat.baseline_ms > 0 && lat.current_ms < lat.baseline_ms * 0.8) {
          netTrend.textContent = "below baseline";
          netTrend.className = "ov-mon-trend t-calm";
          netTrend.title = `Current ${fmtMs(lat.current_ms)} vs 24h baseline ${fmtMs(lat.baseline_ms)}`;
        } else {
          netTrend.textContent = "normal";
          netTrend.className = "ov-mon-trend";
          netTrend.title = "Latency is within its normal range";
        }
      }
    }

    const secSpark = document.getElementById("ov-sec-spark");
    if (secSpark) secSpark.innerHTML = ovSpark((sec.series || []).map((b) => b[1]));

    const secTrend = document.getElementById("ov-sec-trend");
    if (secTrend) {
      const st = sec.stats || {};
      const cur = st.hits_1m;
      const perMin = st.hits_10m != null ? st.hits_10m / 10 : null;
      if (cur == null || perMin == null) {
        secTrend.hidden = true;
      } else {
        secTrend.hidden = false;
        if (cur > Math.max(2, perMin * 1.8)) {
          secTrend.textContent = `▲ ${(cur / Math.max(perMin, 0.1)).toFixed(1)}× 10m avg`;
          secTrend.className = "ov-mon-trend t-hot";
          secTrend.title = `${cur}/min now vs ${perMin.toFixed(1)}/min average over 10 minutes`;
        } else if (cur <= perMin * 0.4) {
          secTrend.textContent = "▼ quiet";
          secTrend.className = "ov-mon-trend t-calm";
          secTrend.title = `${cur}/min now vs ${perMin.toFixed(1)}/min average over 10 minutes`;
        } else {
          secTrend.textContent = "steady";
          secTrend.className = "ov-mon-trend";
          secTrend.title = `${cur}/min now vs ${perMin.toFixed(1)}/min average over 10 minutes`;
        }
      }
    }

    const wgPeers = ((d.wg || {}).peers || []);
    const nowSec = Math.floor(Date.now() / 1000);
    const wgOnline = wgPeers.filter((p) => (p.last_handshake || 0) > nowSec - 180).length;
    els.ovWgPeers.textContent = wgPeers.length ? `${wgOnline}/${wgPeers.length}` : "—";
    els.ovWgPeers.title = "WireGuard peers with a handshake in the last 3 minutes";

    const dnsT = dns.totals || {};
    const dnsOk = !!(dns.ok && dnsT.queries);
    const blocked = dnsT.nxdomain || 0;
    const allowed = Math.max(0, (dnsT.queries || 0) - blocked);
    // DNS blocked: the blocklists' real block rate over 24 h (Blocklists >
    // Activity). Only without that data, the NXDOMAIN share, labelled as such
    // (NXDOMAIN also counts names that simply don't exist).
    const dbLabel = els.ovDnsBlocked.nextElementSibling;
    const dA = d.dnsa;
    const known = dA ? (dA.points || []).filter((p) => p[2] != null) : [];
    const kb = known.reduce((a, p) => a + (p[1] || 0), 0), kq = known.reduce((a, p) => a + (p[1] || 0) + p[2], 0);
    if (dA && kq) {
      els.ovDnsBlocked.textContent = blaPct(kb, kq) + "%";
      els.ovDnsBlocked.title = `${formatNumber(kb)} of ${formatNumber(kq)} queries blocked by your blocklists` +
        (known.length < (dA.points || []).length ? " (counted since the router started recording queries)" : " in the last 24 hours");
      if (dbLabel) dbLabel.textContent = "DNS blocked";
    } else if (dA) {
      els.ovDnsBlocked.textContent = formatNumber(dA.blocked || 0);
      els.ovDnsBlocked.title = "Queries blocked by your blocklists in the last 24 hours (the block rate appears once query counts are recorded)";
      if (dbLabel) dbLabel.textContent = "DNS blocked 24h";
    } else {
      els.ovDnsBlocked.textContent = dnsOk && dnsT.nxdomain != null
        ? Math.round(blocked / Math.max(1, dnsT.queries) * 100) + "%"
        : (dnsT.queries ? formatNumber(dnsT.queries) : "—");
      els.ovDnsBlocked.title = dnsOk && dnsT.nxdomain != null
        ? `${formatNumber(blocked)} NXDOMAIN answers of ${formatNumber(dnsT.queries)} queries: blocked domains plus names that don't exist`
        : "Total queries";
      if (dbLabel) dbLabel.textContent = dnsOk && dnsT.nxdomain != null ? "NXDOMAIN" : "DNS queries";
    }

    const pieGreen = cssVar("--green", "#3fb950");
    const pieRed = cssVar("--red", "#f85149");
    const pieBlue = cssVar("--accent", "#4f8cff");
    const pieAmber = cssVar("--amber", "#d29922");
    const memSlices = [
      { label: "Used", value: mem.used || 0, color: pieBlue },
      { label: "Available", value: (mem.available || mem.total || 0), color: pieGreen },
    ];
    const fwSlices = [
      { label: "Allow", value: (fw.traffic || {}).allow || 0, color: pieGreen },
      { label: "Block", value: (fw.traffic || {}).block || 0, color: pieRed },
    ];
    const sinkholeSlices = [
      { label: "Allowed", value: allowed, color: pieGreen },
      { label: "Blocked", value: blocked, color: pieRed },
    ];
    const ipvSlices = [
      { label: "IPv4", value: Math.max(0, (dnsT.queries || 0) - (dnsT.ipv6 || 0)), color: "#4f8cff" },
      { label: "IPv6", value: dnsT.ipv6 || 0, color: "#a371f7" },
    ];
    const cacheSlices = [
      { label: "Cache hit", value: dnsT.cachehits || 0, color: pieGreen },
      { label: "Cache miss", value: dnsT.cachemiss || 0, color: pieAmber },
    ];

    // Categorical donuts use one anchored ramp (see donutRamp) so categories
    // stay distinguishable in every theme. Only the first 6 entries can be
    // visible — drawDonut folds the tail into a muted "Other".
    // One designed Overview palette: blue, teal, violet, amber, green, red.
    const donutColors = ["#4f8cff", "#39c5cf", "#a371f7", "#d29922", "#3fb950", "#f85149"];
    const qtypeSlices = (dns.qtypes || []).map((q, i) => ({
      label: q.label, value: q.count, color: donutColors[i % donutColors.length],
    }));
    const countrySlices = (sec.countries || []).map((c, i) => ({
      label: !c.name || c.name === "??" ? "Unknown" : c.name,
      value: c.count,
      color: donutColors[i % donutColors.length],
    }));

    const ifaces = bw.interfaces || [];
    const totDown = ifaces.reduce((n, i) => n + (i.rx_total || 0), 0);
    const totUp = ifaces.reduce((n, i) => n + (i.tx_total || 0), 0);
    const bwSlices = [
      { label: "Down", value: totDown, color: "#4f8cff" },
      { label: "Up", value: totUp, color: "#d29922" },
    ];

    const fwTot = ((fw.traffic || {}).allow || 0) + ((fw.traffic || {}).block || 0);
    const fwPct = fwTot ? Math.round((fw.traffic.block || 0) / fwTot * 100) + "% block" : "";

    ovPie(els.ovPieSinkhole, sinkholeSlices, blocked && allowed ? Math.round(blocked / (blocked + allowed) * 100) + "% blocked" : "");
    ovPie(els.ovPieQtypes, qtypeSlices, dnsT.queries ? `${formatNumber(dnsT.queries)} queries` : "");
    ovPie(els.ovPieIpv, ipvSlices, dnsT.ipv6 ? Math.round((dnsT.ipv6 / Math.max(1, dnsT.queries)) * 100) + "% IPv6" : "");
    ovPie(els.ovPieMem, memSlices, mem.total ? Math.round((mem.used || 0) / mem.total * 100) + "% used" : "");
    ovPie(els.ovPieFw, fwSlices, fwPct);
    ovPie(els.ovPieCountries, countrySlices, (sec.stats || {}).unique_ips ? `${formatNumber((sec.stats || {}).unique_ips)} sources` : "");
    ovPie(els.ovPieBw, bwSlices, totDown + totUp ? `${formatBytes(totDown + totUp)} total` : "", formatBytes(totDown + totUp));
    ovPie(els.ovPieCache, cacheSlices, dnsT.hitrate != null ? Math.round(dnsT.hitrate * 100) + "% hit" : "");

    els.ovResHint.textContent = sys.uptime != null ? "Live · 5 min" : "";
    liveSysSnap = sys;

    els.ovBwHint.textContent = ifaces.length
      ? `${ifaces.map((i) => i.name).join(", ")} · live 5 min`
      : "Collecting samples…";
    liveBwSnap = bw;

    els.ovLatHint.textContent = (d.latHistory || []).length
      ? `ping ${((sys.latency || {}).target || "")} · past hour`
      : "Collecting samples…";
    els.ovJitHint.textContent = (d.latHistory || []).length
      ? `ping ${((sys.latency || {}).target || "")} · past hour`
      : "Collecting samples…";
    if (!liveLatSnap.length) liveLatSnap = d.latHistory || [];

    renderOvAttacks(sec);

    const clients = (bw.clients || []).slice(0, 6).sort((a, b) => (b.rx_bytes_per_s || 0) - (a.rx_bytes_per_s || 0));
    // The Overview Top Talkers / Suricata cards were replaced by the Router
    // Insights panel (insights.js); skip if their markup is gone.
    if (els.ovTalkersBody) els.ovTalkersBody.innerHTML = clients.length
      ? clients.map((c) => `
        <tr>
          <td><span class="mono">${esc(c.ip)}</span>${c.hostname ? `<span class="muted"> · ${esc(c.hostname)}</span>` : ""}</td>
          <td>${formatMBs(c.rx_bytes_per_s)}</td>
          <td>${formatMBs(c.tx_bytes_per_s)}</td>
        </tr>`).join("")
      : `<tr><td colspan="3" class="empty">No client traffic yet.</td></tr>`;

    const sur = d.sur || {};
    if (els.ovSuricataHint) els.ovSuricataHint.textContent = sur.enabled ? `${formatNumber(sur.count_24h)} alerts in last 24h` : "not running";
    if (els.ovSuricataBody) els.ovSuricataBody.innerHTML = sur.enabled && (sur.top || []).length
      ? (sur.top || []).slice(0, 6).map((a) => `
        <tr>
          <td>${esc(a.sig)}</td>
          <td><span class="badge sev-${esc(a.severity)}">${esc(a.severity)}</span></td>
          <td>${formatNumber(a.count)}</td>
        </tr>`).join("")
      : `<tr><td colspan="3" class="empty">${esc(sur.hint || "No Suricata alerts.")}</td></tr>`;

    renderWanCard(sys);
    renderWgCard(d.wg || {});
  }

  function renderWanCard(sys) {
    const body = document.getElementById("ov-wan-body");
    const hint = document.getElementById("ov-wan-hint");
    const wan = sys.wan || {};
    if (!body) return;
    const card = body.closest(".card");
    if (!wan.ifname) {
      hint.textContent = "no default route";
      body.innerHTML = `<p class="muted">No WAN interface detected.</p>`;
      if (card) card.classList.remove("is-up"), card.classList.add("is-down");
      return;
    }
    const up = (wan.state || "").toUpperCase() === "UP";
    hint.textContent = wan.ifname;
    if (card) card.classList.toggle("is-up", up), card.classList.toggle("is-down", !up);
    const rows = [];
    const row = (label, value, cls) => `
      <div class="ov-kv-row">
        <span class="ov-kv-label">${esc(label)}</span>
        <span class="ov-kv-value ${cls || ""}">${esc(value || "—")}</span>
      </div>`;
    rows.push(row("Link", `${wan.ifname} · ${(wan.state || "—").toUpperCase()}`, up ? "ok" : "down"));
    rows.push(row("IPv4", wan.ipv4));
    for (const a of (wan.ipv6 || []).slice(0, 3)) rows.push(row("IPv6", a));
    if ((wan.ipv6 || []).length > 3) rows.push(row("", `+${wan.ipv6.length - 3} more global v6 addrs`));
    rows.push(row("Gateway v4", wan.gateway4));
    rows.push(row("Gateway v6", wan.gateway6));
    body.innerHTML = rows.join("");
  }

  function renderWgCard(wg) {
    const body = document.getElementById("ov-wg-body");
    if (!body) return;
    const card = document.getElementById("ov-post-wg");
    const hint = document.getElementById("ov-wg-hint");
    const toggle = els.ovWgToggle;
    if (!wg || !wg.configured) {
      if (hint) {
        hint.textContent = "WireGuard is not configured.";
        hint.title = hint.textContent;
      }
      if (els.ovWgState) els.ovWgState.textContent = "—";
      if (els.ovWgUnit) els.ovWgUnit.textContent = "not configured";
      if (els.ovWgFoot) els.ovWgFoot.textContent = "";
      if (toggle) toggle.hidden = true;
      body.innerHTML = `<p class="muted">Set it up from the WireGuard page to add VPN peers.</p>`;
      if (card) {
        card.classList.remove("is-up", "is-down");
        card.removeAttribute("data-state");
      }
      return;
    }
    const iface = wg.interface || {};
    const peers = wg.peers || [];
    const now = Math.floor(Date.now() / 1000);
    const ONLINE_WINDOW = 180;
    const online = peers.filter((p) => (p.last_handshake || 0) > now - ONLINE_WINDOW);
    const up = !!iface.up;
    if (els.ovWgState) els.ovWgState.textContent = `${online.length} / ${peers.length}`;
    if (els.ovWgUnit) els.ovWgUnit.textContent = peers.length === 1 ? "peer online" : "peers online";
    if (hint) {
      hint.textContent = up
        ? `Tunnel up · ↓ ${formatBytes(iface.rx || 0)} · ↑ ${formatBytes(iface.tx || 0)}`
        : "Interface stopped — peers are offline.";
      hint.title = hint.textContent;
    }
    if (els.ovWgFoot) els.ovWgFoot.textContent = `${iface.name || "wg0"} · UDP ${iface.listen_port || "—"}`;
    if (toggle) {
      toggle.hidden = state.role !== "admin";
      toggle.dataset.on = up ? "1" : "0";
      toggle.setAttribute("aria-pressed", up ? "true" : "false");
      toggle.title = up ? "Disable WireGuard" : "Enable WireGuard";
      if (els.ovWgToggleLabel) els.ovWgToggleLabel.textContent = up ? "Enabled" : "Disabled";
      toggle.disabled = false;
    }
    if (card) {
      card.classList.toggle("is-up", up);
      card.classList.toggle("is-down", !up);
      card.dataset.state = up ? "ok" : "bad";
    }
    const peerRows = peers.slice(0, 5).map((p) => {
      const age = (p.last_handshake || 0) > 0 ? formatUptime(now - p.last_handshake) : "never";
      const isOn = (p.last_handshake || 0) > now - ONLINE_WINDOW;
      return `
        <div class="ov-wg-peer">
          <span>${esc(p.name || p.address)}${isOn ? ' <span class="badge badge-ok">on</span>' : ""}</span>
          <span class="muted">hs ${esc(age)} · ↓${formatBytes(p.rx || 0)} ↑${formatBytes(p.tx || 0)}</span>
        </div>`;
    }).join("");
    body.innerHTML = peers.length
      ? `<div class="ov-wg-peers">${peerRows}</div>`
      : `<p class="muted">No peers configured.</p>`;
  }

  async function toggleOverviewWireguard() {
    const btn = els.ovWgToggle;
    if (!btn || btn.hidden) return;
    if (state.role !== "admin") return;
    const on = btn.dataset.on === "1";
    if (!(await window.twConfirm(on
      ? "Disable WireGuard?\n\nAll VPN peers disconnect immediately. If you are connected through WireGuard, " +
        "you will lose access to this dashboard until the tunnel is enabled again."
      : "Enable WireGuard?\n\nThe wg0 interface will start with the saved configuration."))) return;
    btn.disabled = true;
    try {
      await postJSON(on ? "/api/wireguard/stop" : "/api/wireguard/start", {});
      await refreshOverview({ force: true });
    } catch (err) {
      showBanner(true, "WireGuard: " + err.message);
      btn.disabled = false;
    }
  }


  // ══════════════════════════════════════════════════════════════════════
  // Overview: system health score
  // ══════════════════════════════════════════════════════════════════════
  const ovPosture = {};          // slow-tier data (updates, exposure, bans, backups)

  function ovPenalty(list, points, severity, text, view) {
    if (points <= 0) return 0;
    list.push({ points, severity, text, view });
    return points;
  }

  function computeOvHealth() {
    const issues = [];
    let lost = 0;
    const sys = (state.ovData && state.ovData.sys) || {};
    const usage = sys.usage || {};

    // ── services (the router's essential list; not installed / off = not judged) ──
    let known = 0;
    for (const r of ((ovEssential() || {}).units || [])) {
      if (!r.counted) continue;
      known += 1;
      if (r.ok) continue;
      const full = OV_SERVICE_WEIGHT[r.unit] || (r.kind === "timer" ? 1 : 3);
      const crit = r.status === "failed" || r.status === "stopped";
      const w = crit ? full : Math.max(1, Math.ceil(full / 2));
      const what = r.kind === "timer" && r.status === "run_failed" ? "last run failed"
        : (r.status_label || r.status).toLowerCase();
      lost += ovPenalty(issues, w, crit && r.kind !== "timer" ? "crit" : "warn", `${r.label}: ${what}`, "system");
    }

    // ── resource pressure ─────────────────────────────────────────────
    const cpu = usage.cpu_pct, mem = usage.mem_pct, disk = usage.disk_pct, swap = usage.swap_pct;
    if (cpu != null) lost += ovPenalty(issues, cpu > 90 ? 8 : cpu > 75 ? 4 : 0,
      cpu > 90 ? "crit" : "warn", `CPU at ${Math.round(cpu)}%`, "system");
    if (mem != null) lost += ovPenalty(issues, mem > 92 ? 8 : mem > 85 ? 4 : 0,
      mem > 92 ? "crit" : "warn", `Memory at ${Math.round(mem)}%`, "system");
    if (disk != null) lost += ovPenalty(issues, disk > 95 ? 15 : disk > 90 ? 8 : disk > 80 ? 3 : 0,
      disk > 90 ? "crit" : "warn", `Root filesystem ${Math.round(disk)}% full`, "system");
    if (swap != null) lost += ovPenalty(issues, swap > 50 ? 4 : 0, "warn",
      `Swap in use (${Math.round(swap)}%)`, "system");

    const temp = (sys.cpu || {}).temp;
    if (temp) lost += ovPenalty(issues, temp > 85 ? 10 : temp > 75 ? 5 : 0,
      temp > 85 ? "crit" : "warn", `CPU temperature ${Math.round(temp)}\u00b0C`, "system");

    const cores = (sys.cpu || {}).cores || 1;
    const load1 = (sys.load || usage.load || [0])[0] || 0;
    lost += ovPenalty(issues, load1 > cores * 2 ? 6 : load1 > cores ? 3 : 0, "warn",
      `Load ${load1.toFixed(2)} on ${cores} core${cores === 1 ? "" : "s"}`, "system");

    // ── WAN quality ───────────────────────────────────────────────────
    // Field names must match build_latency(): current_ms / loss_1h_pct /
    // jitter_ms / baseline_ms.
    const lat = sys.latency || {};
    const loss = lat.loss_1h_pct;
    if (loss != null) lost += ovPenalty(issues, loss > 5 ? 12 : loss > 1 ? 5 : 0,
      loss > 5 ? "crit" : "warn", `WAN packet loss ${Number(loss).toFixed(1)}%`, "overview");
    const rtt = lat.current_ms;
    if (rtt != null) lost += ovPenalty(issues, rtt > 150 ? 5 : 0, "warn",
      `WAN latency ${Math.round(rtt)} ms`, "overview");
    const jit = lat.jitter_ms;
    if (jit != null) lost += ovPenalty(issues, jit > 30 ? 4 : 0, "warn",
      `WAN jitter ${Number(jit).toFixed(1)} ms`, "overview");
    if ((sys.wan || {}).state && sys.wan.state !== "UP" && sys.wan.state !== "UNKNOWN") {
      lost += ovPenalty(issues, 25, "crit", `WAN link is ${sys.wan.state}`, "overview");
    }

    // ── posture (advisory) ────────────────────────────────────────────
    if (ovPosture.updates && ovPosture.updates.upgradable > 0) {
      const n = ovPosture.updates.upgradable;
      lost += ovPenalty(issues, n > 30 ? 5 : 3, "info",
        `${n} package update${n === 1 ? "" : "s"} available`, "system");
    }
    // one owner-set threshold (System > Backups) for this, the sidebar badge and the incident
    const bkStale = ovPosture.backupStaleDays || 8;
    if (ovPosture.backupAgeDays != null && ovPosture.backupAgeDays > bkStale) {
      lost += ovPenalty(issues, ovPosture.backupAgeDays > 2 * bkStale ? 4 : 2, "info",
        `Last backup ${Math.round(ovPosture.backupAgeDays)} days ago (limit ${bkStale})`, "backups");
    }
    if (ovPosture.failedUnits > 0) {
      lost += ovPenalty(issues, Math.min(6, ovPosture.failedUnits * 2), "warn",
        `${ovPosture.failedUnits} failed systemd unit${ovPosture.failedUnits === 1 ? "" : "s"}`, "system");
    }

    // ── security telemetry (already cached in the mid tier) ───────────
    const sur = (state.ovData || {}).sur || {};
    if (sur.enabled !== false && sur.count_24h > 0) {
      const high = (sur.alerts || []).filter((a) => a.severity === "HIGH").length;
      if (high) lost += ovPenalty(issues, Math.min(6, Math.max(2, Math.ceil(high / 8))), "warn",
        `${high} high-severity IDS alert${high === 1 ? "" : "s"} (recent)`, "security");
    }

    // ── DHCP pool headroom ────────────────────────────────────────────
    const sysDhcp = sys.dhcp || {};
    let poolSize = 0;
    for (const pool of (sysDhcp.pools || [])) {
      const range = String(pool).split("-").map((x) => x.trim());
      if (range.length !== 2) continue;
      const toInt = (ip) => ip.split(".").reduce((n, o) => (n << 8) + (parseInt(o, 10) || 0), 0) >>> 0;
      const a = toInt(range[0]), b = toInt(range[1]);
      if (b >= a) poolSize += (b - a + 1);
    }
    if (poolSize) {
      const leased = ((state.ovData || {}).leases || []).length;
      const poolPct = Math.round(leased / poolSize * 100);
      if (poolPct > 90) lost += ovPenalty(issues, 6, "crit",
        `DHCP pool ${poolPct}% used (${leased}/${poolSize})`, "clients");
      else if (poolPct > 80) lost += ovPenalty(issues, 3, "warn",
        `DHCP pool ${poolPct}% used (${leased}/${poolSize})`, "clients");
    }

    const score = Math.max(0, Math.min(100, Math.round(100 - lost)));
    issues.sort((a, b) => b.points - a.points);
    return { score, issues, known, ready: known > 0 || !!sys.uptime };
  }

  const OV_HEALTH_BANDS = [
    [90, "Healthy",  "ok",   "Every monitored service is up and resources are comfortable."],
    [75, "Good",     "ok",   "Running normally with a few things worth a look."],
    [50, "Degraded", "warn", "Something is off \u2014 review the items below."],
    [25, "At risk",  "bad",  "Multiple problems are affecting this router."],
    [0,  "Critical", "bad",  "Core services are down. The network is likely impacted."],
  ];

  function renderOvHealth() {
    const ring = document.getElementById("ov-health-ring");
    if (!ring) return;
    const { score, issues, ready } = computeOvHealth();
    const scoreEl = document.getElementById("ov-health-score");
    const verdictEl = document.getElementById("ov-health-verdict");
    const subEl = document.getElementById("ov-health-sub");
    const listEl = document.getElementById("ov-health-issues");
    const hintEl = document.getElementById("ov-health-hint");

    if (!ready) {
      if (scoreEl) scoreEl.textContent = "\u2014";
      if (verdictEl) verdictEl.textContent = "Checking\u2026";
      return;
    }

    const band = OV_HEALTH_BANDS.find((b) => score >= b[0]) || OV_HEALTH_BANDS[OV_HEALTH_BANDS.length - 1];
    const card = ring.closest(".ov-health-card");
    if (card) card.dataset.state = band[2];

    // r=52 -> circumference 326.7
    const CIRC = 2 * Math.PI * 52;
    ring.style.strokeDasharray = CIRC.toFixed(1);
    ring.style.strokeDashoffset = (CIRC * (1 - score / 100)).toFixed(1);

    if (scoreEl) scoreEl.textContent = score;
    if (verdictEl) verdictEl.textContent = band[1];
    if (subEl) subEl.textContent = issues.length ? band[3] : band[3];
    if (hintEl) hintEl.textContent = issues.length
      ? `${issues.length} item${issues.length === 1 ? " needs" : "s need"} attention`
      : "nothing to report";

    if (listEl) {
      const SEV = { crit: "Critical", warn: "Warning", info: "Notice" };
      if (!issues.length) {
        listEl.innerHTML = `<li class="ov-issue sev-ok"><span class="ov-issue-dot"></span>` +
          `<span class="ov-issue-text">All clear — services, resources and backups look healthy</span></li>`;
      } else {
        const shown = issues.slice(0, 6);
        const more = issues.length - shown.length;
        listEl.innerHTML = shown.map((i) => {
          const view = i.view || "";
          const attrs = view ? ` data-view="${esc(view)}" role="button" tabindex="0"` : "";
          return `<li class="ov-issue sev-${i.severity}"${attrs}>` +
          `<span class="ov-issue-dot"></span>` +
          `<span class="ov-issue-text">${esc(i.text)}</span>` +
          `<span class="ov-issue-sev">${SEV[i.severity] || ""}</span></li>`;
        }).join("") +
          (more > 0 ? `<li class="ov-issue sev-more"><span class="ov-issue-dot"></span>` +
            `<span class="ov-issue-text">+${more} more item${more === 1 ? "" : "s"}</span></li>` : "");
        if (window.twAskButton) {
          listEl.querySelectorAll(".ov-issue:not(.sev-more)").forEach((li, k) => {
            const i = shown[k];
            const sev = SEV[i.severity] || "Notice";
            const b = window.twAskButton({
              iconOnly: true,
              title: "Ask AI about: " + i.text,
              context: "Overview › Health › " + i.text,
              text: "My Overview health card (score " + score + "/100, " + band[1] + ") lists this item as " + sev.toLowerCase() +
                ":\n\n\"" + i.text + "\"\n\nWhat does it mean, what is the likely cause, and how do I fix it?",
            });
            if (b) li.insertBefore(b, li.querySelector(".ov-issue-sev"));
          });
        }
      }
    }
  }

  // ── Swap / temperature / load tiles + usage mini-bars ───────────────
  // Overview "Attacks on your internet connection" (3.6.x): a compact summary
  // of /api/security in place of the second full attack map; the map itself
  // stays on Security › Attacks (the link opens it).
  function renderOvAttacks(sec) {
    const nums = document.getElementById("ov-atk-nums");
    if (!nums || !sec) return;
    const st = sec.stats || {};
    els.ovGeoHint.textContent = (sec.geo_db && sec.geo_db.hint) || (sec.started ? `since ${TWChart.fmt.clock(sec.started)}` : "");
    const n = (v) => esc(formatNumber(v || 0));
    nums.innerHTML = `
      <div><b class="tw-red">${n(st.hits)}</b><span>blocked attempts</span></div>
      <div><b>${n(st.unique_ips)}</b><span>sources</span></div>
      <div><b>${n(st.countries)}</b><span>countries</span></div>
      <div><b>${n(st.hits_10m)}</b><span>in the last 10 min</span></div>`;
    const row = (name, extra, c, lead, title) => `<li class="bla-row" title="${esc(title)}">
        <span class="bla-name">${name}</span>
        <span class="bla-bar" aria-hidden="true"><i style="width:${Math.max(2, (c / (lead || 1)) * 100).toFixed(1)}%"></i></span>
        <span class="bla-num"><b>${esc(formatNumber(c))}</b>${extra}</span></li>`;
    const cs = (sec.countries || []).slice(0, 5), hits = st.hits || 1;
    document.getElementById("ov-atk-countries").innerHTML = cs.length
      ? cs.map((c) => row(`${flagEmoji(c.iso)} ${esc(c.iso === "??" || !c.name ? "Unknown" : c.name)}`,
          `<span class="muted">${Math.round((c.count / hits) * 100)} %</span>`, c.count, cs[0].count,
          `${c.name || "Unknown"}: ${formatNumber(c.count)} blocked attempts`)).join("")
      : '<li class="empty empty-sm">No attacks recorded yet. Blocked connection attempts from the internet show up here.</li>';
    const ips = (sec.by_ip || []).slice().sort((a, b) => b.count - a.count).slice(0, 5);
    document.getElementById("ov-atk-ips").innerHTML = ips.length
      ? ips.map((x) => row(`<span class="mono">${esc(x.ip)}</span>`,
          `<span class="muted">${esc(x.iso || "")}</span>`, x.count, ips[0].count,
          `${x.ip} · ${[x.city, x.country].filter(Boolean).join(", ")}${x.isp ? " · " + x.isp : ""} · last port ${x.port || "?"}`)).join("")
      : '<li class="empty empty-sm">No sources yet.</li>';
  }

  function renderOvTiles(sys) {
    const usage = sys.usage || {};
    const set = (id, text, title) => {
      const el = document.getElementById(id);
      if (!el) return;
      el.textContent = text;
      if (title) el.title = title;
    };
    const bar = (id, pct, warn, crit) => {
      const el = document.getElementById(id);
      if (!el) return;
      const v = Math.max(0, Math.min(100, pct || 0));
      el.style.width = v + "%";
      el.style.background = v >= crit ? cssVar("--red", "#f85149")
        : v >= warn ? cssVar("--amber", "#d29922") : "";
    };

    const swap = (sys.swap || {});
    set("ov-swap", swap.total ? Math.round(usage.swap_pct || 0) + "%" : "off",
      swap.total ? `${formatBytes(swap.used || 0)} of ${formatBytes(swap.total)} swap in use`
                 : "No swap configured");

    const temp = (sys.cpu || {}).temp;
    set("ov-temp", temp ? Math.round(temp) + "\u00b0C" : "\u2014",
      temp ? "CPU package temperature" : "No temperature sensor exposed");
    const tEl = document.getElementById("ov-temp");
    // Colour must mean "hot", not just "this tile is red"
    if (tEl) tEl.style.color = temp == null ? ""
      : temp > 85 ? cssVar("--red", "#f85149")
      : temp > 75 ? cssVar("--amber", "#d29922")
      : cssVar("--green", "#3fb950");

    const load = (sys.load || usage.load || []);
    const cores = (sys.cpu || {}).cores || 1;
    set("ov-load", load.length ? Number(load[0]).toFixed(2) : "\u2014",
      load.length ? `1m ${load[0]} \u00b7 5m ${load[1]} \u00b7 15m ${load[2]} across ${cores} core${cores === 1 ? "" : "s"}` : "");
    const lEl = document.getElementById("ov-load");
    if (lEl && load.length) lEl.style.color = load[0] > cores * 2 ? cssVar("--red", "#f85149")
      : load[0] > cores ? cssVar("--amber", "#d29922") : "";

    bar("ov-cpu-bar", usage.cpu_pct, 75, 90);
    bar("ov-mem-bar", usage.mem_pct, 85, 92);
    bar("ov-disk-bar", usage.disk_pct, 80, 90);
    bar("ov-swap-bar", usage.swap_pct, 25, 50);

    // DHCP pool occupancy — the "will I run out of addresses soon?" signal.
    const dhcp = sys.dhcp || {};
    const leases = lanLeases((state.ovData || {}).leases || [], dhcp.subnet);
    let poolSize = 0;
    for (const pool of (dhcp.pools || [])) {
      const range = String(pool).split("-").map((x) => x.trim());
      if (range.length !== 2) continue;
      const toInt = (ip) => ip.split(".").reduce((n, o) => (n << 8) + (parseInt(o, 10) || 0), 0) >>> 0;
      const a = toInt(range[0]), b = toInt(range[1]);
      if (b >= a) poolSize += (b - a + 1);
    }
    const poolBar = document.getElementById("ov-dhcp-bar");
    if (poolSize) {
      const pct = Math.min(100, Math.round(leases.length / poolSize * 100));
      set("ov-dhcp-pool", pct + "%", `${leases.length} of ${poolSize} addresses leased`);
      if (poolBar) {
        poolBar.style.width = pct + "%";
        poolBar.style.background = pct >= 90 ? cssVar("--red", "#f85149")
          : pct >= 75 ? cssVar("--amber", "#d29922") : "";
      }
    } else {
      set("ov-dhcp-pool", "—", "No DHCP pool reported");
      if (poolBar) poolBar.style.width = "0%";
    }
  }

  // Leases inside the LAN's subnet (the pool tiles compare them with the
  // LAN pool; leases of VLANs / other networks used to count against it).
  function lanLeases(leases, subnet) {
    const m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(String(subnet || "").trim());
    if (!m) return leases;
    const toInt = (ip) => String(ip).split(".").reduce((n, o) => ((n << 8) + (parseInt(o, 10) || 0)) >>> 0, 0);
    const bits = +m[2], mask = bits ? (0xffffffff << (32 - bits)) >>> 0 : 0, base = (toInt(m[1]) & mask) >>> 0;
    return leases.filter((l) => /^\d+\.\d+\.\d+\.\d+$/.test(l.ip || "") && ((toInt(l.ip) & mask) >>> 0) === base);
  }

  // ── LAN / DHCP panel ────────────────────────────────────────────────
  function renderOvLan(d) {
    const body = document.getElementById("ov-lan-body");
    if (!body) return;
    const sys = d.sys || {};
    const dhcp = sys.dhcp || {};
    const leases = lanLeases(d.leases || [], dhcp.subnet);
    const online = leases.filter((l) => l.online).length;

    // Pool size from the first "start - end" range Kea reports
    let poolSize = 0;
    for (const pool of (dhcp.pools || [])) {
      const m = String(pool).split("-").map((x) => x.trim());
      if (m.length !== 2) continue;
      const toInt = (ip) => ip.split(".").reduce((n, o) => (n << 8) + (parseInt(o, 10) || 0), 0) >>> 0;
      const a = toInt(m[0]), b = toInt(m[1]);
      if (b >= a) poolSize += (b - a + 1);
    }
    const used = leases.length;
    const pct = poolSize ? Math.min(100, Math.round(used / poolSize * 100)) : 0;
    const poolCls = pct > 90 ? "down" : pct > 75 ? "" : "ok";

    const row = (label, value, cls) =>
      `<div class="ov-kv-row"><span class="ov-kv-label">${esc(label)}</span>` +
      `<span class="ov-kv-value ${cls || ""}">${esc(value == null || value === "" ? "\u2014" : String(value))}</span></div>`;

    let html = "";
    html += row("Subnet", dhcp.subnet || "\u2014");
    html += row("Gateway", dhcp.router || "\u2014");
    html += row("Clients online", `${online} of ${leases.length} known`, online ? "ok" : "");
    if (poolSize) {
      html += row("DHCP pool", `${used} / ${poolSize} (${pct}%)`, poolCls);
      html += `<div class="ov-pool"><i style="width:${pct}%" class="${poolCls === "down" ? "hot" : ""}"></i></div>`;
    } else if ((dhcp.pools || []).length) {
      html += row("DHCP pool", (dhcp.pools || []).join(", "));
    }
    const lanV6 = (sys.interfaces || []).find((i) => (i.ipv6 || []).length && i.name !== (sys.wan || {}).ifname);
    if (lanV6) html += row("IPv6", (lanV6.ipv6 || [])[0]);
    body.innerHTML = html;

    const hint = document.getElementById("ov-lan-hint");
    if (hint) hint.textContent = dhcp.domain ? dhcp.domain : "";
  }

  // ── Posture cards (slow tier) ───────────────────────────────────────
  function setPost(valId, subId, value, sub, cardId, state) {
    const v = document.getElementById(valId), sEl = document.getElementById(subId);
    if (v) v.textContent = value;
    if (sEl && sub != null) sEl.textContent = sub;
    const card = cardId && document.getElementById(cardId);
    if (card) card.dataset.state = state || "";
  }

  function ovChip(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text || "";
  }
  function ovViz(id, html) {
    const el = document.getElementById(id);
    if (el) el.innerHTML = html || "";
  }
  function ovFoot(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text || "";
  }
  function ovCountdown(ts) {
    if (!ts) return "";
    const secs = ts - Date.now() / 1000;
    if (secs <= 0) return "now";
    if (secs < 3600) return Math.max(1, Math.ceil(secs / 60)) + "m";
    if (secs < 86400) return Math.ceil(secs / 3600) + "h";
    return Math.ceil(secs / 86400) + "d";
  }

  function renderOvPosture() {
    const u = ovPosture.updates;
    if (u) {
      const n = Math.max(0, u.upgradable || 0);
      const running = !!u.running;
      setPost("ov-updates-val", "ov-updates-sub",
        running ? (u.percent != null ? Math.round(u.percent) + "%" : "Working") :
        n === 0 ? "Up to date" : String(n),
        running ? (u.phase || "updating…")
                : n === 0 ? (u.last_check ? "checked " + formatRelative(u.last_check) : "no updates pending")
                          : `package${n === 1 ? "" : "s"} upgradable`,
        "ov-post-updates", n === 0 && !running ? "ok" : n > 30 ? "warn" : "info");
      ovChip("ov-updates-chip", running ? "Updating" : n === 0 ? "Clean" : n > 30 ? "Attention" : "Pending");
      if (running) {
        const pct = Math.max(2, Math.min(100, u.percent || 0));
        ovViz("ov-updates-viz",
          `<div class="ov-bar"><i style="width:${pct}%"></i></div>
           <div class="ov-bar-legend"><span>upgrade in progress</span><b>${Math.round(u.percent || 0)}%</b></div>`);
      } else {
        ovViz("ov-updates-viz",
          `<div class="ov-mini"><span>Last check</span><b>${esc(u.last_check ? formatRelative(u.last_check) : "never")}</b></div>
           <div class="ov-mini"><span>Last upgrade</span><b>${esc(u.last_upgrade ? formatRelative(u.last_upgrade) : "—")}</b></div>`);
      }
      ovFoot("ov-updates-foot", u.distro ? esc(u.distro) : (n ? `${n} waiting` : "nothing pending"));
    }

    if (ovPosture.exposed != null) {
      const n = ovPosture.exposed, d = ovPosture.dmzCount || 0, tot = n + d;
      setPost("ov-exposed-val", "ov-exposed-sub", String(tot),
        tot ? "reachable from the internet" : "nothing reachable",
        "ov-post-exposed", d ? "warn" : n ? "info" : "ok");
      ovChip("ov-exposed-chip", d ? "DMZ live" : n ? "Forwarded" : "Sealed");
      ovViz("ov-exposed-viz",
        `<div class="ov-split">${n ? `<i class="pf" style="width:${(n / tot * 100).toFixed(1)}%"></i>` : ""}${d ? `<i class="dmz" style="width:${(d / tot * 100).toFixed(1)}%"></i>` : ""}</div>
         <div class="ov-bar-legend">
           <span><i class="ov-dot" style="background:var(--accent)"></i><b>${n}</b> forward${n === 1 ? "" : "s"}</span>
           <span><i class="ov-dot" style="background:var(--amber)"></i><b>${d}</b> DMZ</span>
         </div>`);
      ovFoot("ov-exposed-foot", tot ? "WAN ingress rules" : "no inbound holes");
    }

    if (ovPosture.bans != null) {
      const count = ovPosture.bans;
      setPost("ov-bans-val", "ov-bans-sub", formatNumber(count),
        "CrowdSec decisions", "ov-post-bans", count ? "info" : "ok");
      ovChip("ov-bans-chip", count ? "Monitoring" : "Clear");
      const dec = ovPosture.decisions || [];
      const tally = new Map();
      dec.forEach((x) => {
        const k = x.scenario || "unknown";
        tally.set(k, (tally.get(k) || 0) + 1);
      });
      const top = [...tally.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
      const colors = ["var(--red)", "var(--amber)", "var(--accent)"];
      if (count && top.length) {
        const shown = top.reduce((a, b) => a + b[1], 0);
        const other = Math.max(0, count - shown);
        const seg = (cls, w, color) => w > 0 ? `<i class="${cls}" style="width:${(w / count * 100).toFixed(1)}%;background:${color}"></i>` : "";
        ovViz("ov-bans-viz",
          `<div class="ov-split">${top.map(([k, v], i) => seg("", v, colors[i])).join("")}${seg("", other, "color-mix(in srgb, var(--muted) 55%, transparent)")}</div>
           <div class="ov-bar-legend ov-ban-legend">${top.map(([k, v], i) =>
             `<span title="${esc(k)}"><i class="ov-dot" style="background:${colors[i]}"></i><span class="nm">${esc(k)}</span><b>${v}</b></span>`).join("")}</div>`);
      } else {
        ovViz("ov-bans-viz", `<div class="ov-split"></div><div class="ov-bar-legend"><span>no active decisions</span><b>0</b></div>`);
      }
      const next = dec.map((x) => x.until_ts).filter(Boolean).sort((a, b) => a - b)[0];
      ovFoot("ov-bans-foot", next ? `next release in ${ovCountdown(next)}` : "no expiry scheduled");
    }

    if (ovPosture.backupAgeDays !== undefined) {
      const a = ovPosture.backupAgeDays;
      const stale = ovPosture.backupStaleDays || 8;
      const fresh = a == null ? 0 : Math.max(0, Math.round(100 * (1 - Math.min(a, stale) / stale)));
      setPost("ov-backup-val", "ov-backup-sub",
        a == null ? "None" : a < 1 ? "Today" : `${Math.round(a)}d ago`,
        a == null ? "no system snapshot" : "system snapshot",
        "ov-post-backup", a == null ? "warn" : a > stale ? "warn" : "ok");
      ovChip("ov-backup-chip", a == null ? "None" : a > stale ? "Stale" : a > stale / 2 ? "Aging" : "Fresh");
      const newest = ovPosture.backupNewest;
      const when = newest
        ? new Date(newest * 1000).toLocaleDateString(undefined, { month: "short", day: "numeric" })
        : "—";
      ovViz("ov-backup-viz",
        `<div class="ov-ring-row">
           <div class="ov-ring" style="--p:${fresh}"><span>${fresh}%</span></div>
           <div class="ov-ring-copy"><b>${when}</b>
             <span>${ovPosture.backupCount || 0} snapshot${(ovPosture.backupCount || 0) === 1 ? "" : "s"} · ${formatBytes(ovPosture.backupSize || 0)}</span></div>
         </div>`);
      ovFoot("ov-backup-foot", a == null ? "create a snapshot" : `age ${Math.round(a)} day${Math.round(a) === 1 ? "" : "s"}`);
    }

    renderOvHealth();
  }

  async function refreshOvPosture() {
    const pick = (p) => p.catch(() => null);
    const [updates, pf, dmz, cs, bks, svcs] = await Promise.all([
      pick(fetchJSON("/api/system/updates")),
      pick(fetchJSON("/api/portforward")),
      pick(fetchJSON("/api/dmz")),
      pick(fetchJSON("/api/crowdsec")),
      pick(fetchJSON("/api/backups/system")),
      pick(fetchJSON("/api/system/services")),
    ]);
    if (updates) ovPosture.updates = updates;
    if (pf) ovPosture.exposed = (pf.rules || []).filter((r) => r.enabled !== false).length;
    if (dmz) ovPosture.dmzCount = dmz.dmz_count || 0;
    if (cs) {
      const decisions = cs.decisions || [];
      ovPosture.bans = decisions.length;
      ovPosture.decisions = decisions;
    }
    if (bks) {
      const list = bks.backups || [];
      const newest = list.reduce((t, b) => Math.max(t, b.time || 0), 0);
      ovPosture.backupNewest = newest || null;
      ovPosture.backupCount = list.length;
      ovPosture.backupSize = list.reduce((sum, b) => sum + (b.size || 0), 0);
      ovPosture.backupAgeDays = newest ? (Date.now() / 1000 - newest) / 86400 : null;
      ovPosture.backupStaleDays = bks.stale_days || 8;
    }
    if (svcs) {
      state.svcData = svcs;
      ovPosture.failedUnits = (svcs.services || []).filter((x) => x.active === "failed").length;
      renderOvServices();
    }
    renderOvPosture();
  }

  // Refresh tiers. Live tiles genuinely need 5s; trends do not, and posture
  // (updates, bans, backups) changes on the order of hours. Splitting these
  // cut the Overview's per-cycle work without losing any freshness that
  // matters - and it costs fewer requests per second than the old flat 5s.
  const OV_MID_MS = 15000;
  const OV_SLOW_MS = 30000;
  const ovTier = { mid: 0, slow: 0 };
  const ovCache = { dns: {}, fw: {}, sur: {}, leases: [], latHistory: [], wg: {} };

  async function refreshOverview(opts) {
    const force = !!(opts && opts.force);
    const now = Date.now();
    try {
      const [sys, bw, sec] = await Promise.all([
        fetchJSON("/api/system"),
        fetchJSON("/api/bandwidth"),
        fetchJSON("/api/security"),
      ]);

      if (force || now - ovTier.mid >= OV_MID_MS) {
        ovTier.mid = now;
        const [dns, fw, sur, leaseResp, latHist, wg, dnsa] = await Promise.all([
          fetchJSON("/api/dns").catch(() => ovCache.dns),
          fetchJSON("/api/firewall").catch(() => ovCache.fw),
          fetchJSON("/api/security/suricata").catch(() => ovCache.sur),
          fetchJSON("/api/leases").catch(() => ({ leases: ovCache.leases })),
          fetchJSON("/api/latency/history?hours=24").catch(() => ({ series: ovCache.latHistory })),
          fetchJSON("/api/wireguard").catch(() => ovCache.wg),
          fetchJSON("/api/blocklists/activity?range=24h").catch(() => null),
        ]);
        ovCache.dnsa = dnsa && dnsa.ok ? dnsa : null;
        ovCache.dns = dns || {};
        ovCache.fw = fw || {};
        ovCache.sur = sur || {};
        ovCache.leases = (leaseResp && leaseResp.leases) || [];
        ovCache.latHistory = (latHist && latHist.series) || [];
        ovCache.wg = wg || {};
      }

      if (force || now - ovTier.slow >= OV_SLOW_MS) {
        ovTier.slow = now;
        refreshOvPosture();        // self-rendering, must not block the tiles
      }

      const payload = {
        sys, bw, sec,
        dns: ovCache.dns, fw: ovCache.fw, sur: ovCache.sur,
        leases: ovCache.leases, latHistory: ovCache.latHistory, wg: ovCache.wg, dnsa: ovCache.dnsa,
      };
      renderOverview(payload);
      // Live Performance: paint from this cycle's server-side history right
      // away (CPU/memory and bandwidth 5 min, latency the past hour) instead of
      // waiting for the 2 s live lane, which only runs while the charts are on screen.
      paintLiveGraphs(sys, bw, (ovCache.latHistory || []).filter((r) => r[0] >= now / 1000 - 3700));
      renderOvTiles(sys);
      renderOvLan(payload);
      renderOvHealth();
    } catch (err) {
      showBanner(true, "Overview error: " + err.message);
    }
  }

  function svcStatusBadge(s) {
    if (s.active === "active") return `<span class="badge badge-ok">${esc(s.active)} · ${esc(s.sub)}</span>`;
    if (s.active === "failed") return `<span class="badge badge-err">${esc(s.active)}</span>`;
    return `<span class="muted">${esc(s.active || "—")}</span>`;
  }

  const SVC_TAB_LABELS = { active: "Active", failed: "Failed / Stopped" };

  const SVC_ACTION_ICONS = {
    start: '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M8 5v14l11-7z"/></svg>',
    stop: '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M6 6h12v12H6z"/></svg>',
    restart: '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M17.65 6.35A7.96 7.96 0 0 0 12 4a8 8 0 1 0 7.73 10h-2.08A6 6 0 1 1 12 6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z"/></svg>',
    reload: '<svg viewBox="0 0 24 24" width="15" height="15" aria-hidden="true"><path d="M12 6v3l4-4-4-4v3c-4.42 0-8 3.58-8 8 0 1.57.46 3.03 1.24 4.26L6.7 14.8A5.87 5.87 0 0 1 6 12c0-3.31 2.69-6 6-6zm6.76 1.74L17.3 9.2c.44.84.7 1.79.7 2.8 0 3.31-2.69 6-6 6v-3l-4 4 4 4v-3c4.42 0 8-3.58 8-8 0-1.57-.46-3.03-1.24-4.26z"/></svg>',
  };

  function svcTabCounts(rows) {
    const counts = { active: 0, failed: 0 };
    for (const s of rows) {
      if (s.active === "active") counts.active++;
      else counts.failed++;
    }
    return counts;
  }

  function svcMatchesTab(s) {
    if (state.svcTab === "active") return s.active === "active";
    return s.active !== "active";
  }

  function renderServices() {
    const rows = ((state.svcData || {}).services || []);
    const isAdmin = state.role === "admin";
    const counts = svcTabCounts(rows);
    document.querySelectorAll("#svc-tabs .svc-tab").forEach((t) => {
      const n = counts[t.dataset.tab] || 0;
      t.textContent = `${SVC_TAB_LABELS[t.dataset.tab] || t.dataset.tab} (${n})`;
    });
    const failedCount = rows.filter((s) => s.active === "failed").length;
    if (els.sysSvcChip) {
      els.sysSvcChip.textContent = !rows.length ? "—"
        : failedCount ? `${formatNumber(failedCount)} failed` : `${formatNumber(counts.active)} active`;
    }
    if (els.sysServicesCard) {
      els.sysServicesCard.dataset.state = !rows.length ? "idle" : failedCount ? "bad" : "ok";
    }
    const visible = rows.filter(svcMatchesTab);
    els.sysServicesBody.innerHTML = visible.length
      ? visible.map((s) => {
          let actions = "";
          if (isAdmin) {
            actions = s.active === "active"
              ? `<button class="btn btn-sm icon-btn" data-action="restart" data-unit="${esc(s.unit)}" type="button" title="Restart ${esc(s.unit)}" aria-label="Restart ${esc(s.unit)}">${SVC_ACTION_ICONS.restart}</button>
                 <button class="btn btn-sm icon-btn" data-action="reload" data-unit="${esc(s.unit)}" type="button" title="Reload ${esc(s.unit)}" aria-label="Reload ${esc(s.unit)}">${SVC_ACTION_ICONS.reload}</button>
                 <button class="btn btn-sm btn-danger icon-btn" data-action="stop" data-unit="${esc(s.unit)}" type="button" title="Stop ${esc(s.unit)}" aria-label="Stop ${esc(s.unit)}">${SVC_ACTION_ICONS.stop}</button>`
              : `<button class="btn btn-sm icon-btn" data-action="start" data-unit="${esc(s.unit)}" type="button" title="Start ${esc(s.unit)}" aria-label="Start ${esc(s.unit)}">${SVC_ACTION_ICONS.start}</button>`;
          }
          return `
        <tr>
          <td><b class="mono">${esc(s.unit)}</b></td>
          <td>${svcStatusBadge(s)}</td>
          <td>${esc(s.desc || "—")}</td>
          <td><div class="svc-actions">${actions}</div></td>
        </tr>`;
        }).join("")
      : `<tr><td colspan="4" class="empty">No services match this filter.</td></tr>`;
  }

  // The essential services come from the router (core_services.py via
  // /api/system/services "essential", 3.4.2): grouped, with a "what stops
  // working" text, Degraded from the functional checks and the timers' last run.
  const OV_PROTECTED_SERVICES = { "nginx.service": "it serves this dashboard" };
  const OV_SVC_CLASS = { running: "ok", ok: "ok", off: "off", degraded: "warn", run_failed: "warn", stopped: "bad", failed: "bad" };

  // Weight = how much of the 100-point health budget this unit is worth.
  // DNS and NAT take the whole LAN down; the agent does not.
  const OV_SERVICE_WEIGHT = {
    "unbound.service": 25,
    "tuxwall-nat.service": 14,
    "kea-dhcp4-server.service": 12,
    "systemd-networkd.service": 12,
    "nginx.service": 8,
    "tuxwall.service": 8,
    "ufw.service": 8,
    "suricata.service": 7,
    "crowdsec.service": 7,
    "crowdsec-firewall-bouncer.service": 5,
    "wg-quick@wg0.service": 4,
    "radvd.service": 4,
    "ssh.socket": 3,
    "tuxwall-sqm.service": 2,
    "tuxwall-agent.service": 1,
  };

  function ovEssential() {
    const e = (state.svcData || {}).essential;
    return e && Array.isArray(e.units) ? e : null;
  }

  function ovSvcWhen(ts) {
    return ts ? formatRelative(ts) : "";
  }

  function ovSvcChip(r, isAdmin) {
    const cls = OV_SVC_CLASS[r.status] || "warn";
    let state = r.status_label || r.status;
    if (r.kind === "timer" && r.status === "ok") state = r.running ? "Running now" : (r.last_run ? "Ran " + ovSvcWhen(r.last_run) : "Not run yet");
    const tip = [r.label + " (" + r.unit + ")", (r.status_label || r.status) + (r.note ? ": " + r.note : "")];
    if (r.kind === "timer") {
      if (r.last_run) tip.push("Last run: " + formatDateTime(r.last_run) + (r.last_result ? " (" + r.last_result + ")" : ""));
      if (r.next_run) tip.push("Next run: " + formatDateTime(r.next_run));
    }
    tip.push("If it is down: " + r.why);
    let action = "";
    const acts = r.actions || [];
    if (isAdmin && !OV_PROTECTED_SERVICES[r.unit] && acts.length) {
      const a = acts[0];
      action = `<button class="ov-svc-act" data-action="${esc(a)}" data-unit="${esc(r.unit)}" type="button" title="${a === "restart" ? "Restart" : "Start"} ${esc(r.unit)}">${SVC_ACTION_ICONS[a]}</button>`;
    }
    return `<div class="ov-svc-chip ${cls}" data-unit="${esc(r.unit)}" data-status="${esc(r.status)}" title="${esc(tip.join("\n"))}">` +
      `<span class="ov-svc-dot"></span>` +
      `<span class="ov-svc-name">${esc(r.label)}</span>` +
      `<span class="ov-svc-state">${esc(state)}</span>${action}</div>`;
  }

  let _ovSvcBound = false;
  function renderOvServices() {
    const grid = document.getElementById("ov-svc-grid");
    if (!grid) return;
    const ess = ovEssential();
    const isAdmin = state.role === "admin";
    const units = ess ? ess.units : [];
    const groups = ess ? (ess.groups || []) : [];
    const html = groups.map((g) => {
      const rows = units.filter((r) => r.group === g.id);
      if (!rows.length) return "";
      return `<div class="ov-svc-group" data-group="${esc(g.id)}"><div class="ov-svc-group-h">${esc(g.label)}</div>` +
        `<div class="ov-svc-group-chips">${rows.map((r) => ovSvcChip(r, isAdmin)).join("")}</div></div>`;
    }).join("");

    const hint = document.getElementById("ov-svc-hint");
    if (hint) hint.textContent = ess ? `${ess.healthy} of ${ess.counted} healthy` : "";
    grid.innerHTML = html || `<p class="muted">No service data.</p>`;

    if (!_ovSvcBound) {
      _ovSvcBound = true;
      grid.addEventListener("click", async (ev) => {
        const btn = ev.target.closest("button[data-action]");
        if (!btn || btn.disabled) return;
        const unit = btn.dataset.unit, action = btn.dataset.action;
        const warn = {
          restart: `Restart ${unit}? Active connections through it may drop.`,
          start: `Start ${unit}?`,
        }[action];
        if (warn && !(await window.twConfirm(warn))) return;
        btn.disabled = true;
        try {
          await postJSON("/api/system/services/action", { unit, action });
          showBanner(false);
        } catch (err) {
          showBanner(true, `${unit} ${action}: ` + err.message);
        }
        await refreshServices();
      });
    }
    renderOvHealth();
  }

  async function refreshServices() {
    try {
      state.svcData = await fetchJSON("/api/system/services");
      renderServices();
      renderOvServices();
    } catch (err) {
      /* best-effort; system view may not be visible */
    }
  }

  function schedule() {
    if (state.timer) clearInterval(state.timer);
    state.timer = setInterval(() => {
      if (!document.hidden) {
        refresh();
        refreshDns();
        refreshDomains();
        refreshFirewall();
        refreshCrowdsec();
        refreshCustomBlocklist();
        refreshBlocklists();
        refreshSystem();
        refreshServices();
        if (sqmVisible()) refreshSqm();
      }
    }, REFRESH_MS);
    if (state.bwTimer) clearInterval(state.bwTimer);
    state.bwTimer = setInterval(() => {
      if (!document.hidden && state.activeView === "bandwidth") {
        refreshBandwidth();
      }
    }, BANDWIDTH_POLL_MS);
    if (state.secTimer) clearInterval(state.secTimer);
    state.secTimer = setInterval(() => {
      if (!document.hidden && state.activeView === "security") {
        refreshSecurity();
        updateSecBanAvailability();
        refreshSuricata();
        refreshZeek();
        refreshZeekQuic();
      refreshAide();
      refreshDeceptionIfVisible();
      }
    }, SECURITY_POLL_MS);
    if (state.wgTimer) clearInterval(state.wgTimer);
    state.wgTimer = setInterval(() => {
      if (!document.hidden && state.activeView === "wireguard") {
        refreshWireguard();
      }
    }, WG_POLL_MS);
    if (state.ovTimer) clearInterval(state.ovTimer);
    state.ovTimer = setInterval(() => {
      if (!document.hidden && state.activeView === "overview") {
        refreshOverview();
      }
    }, OV_POLL_MS);
  }

  const THEME_STORAGE_KEY = "tuxwall-theme";
  const THEME_COLOR_KEYS = ["bg", "bg-elev", "card", "border", "text", "muted", "accent", "green", "red", "amber"];
  const THEME_SWATCH_KEYS = ["bg", "card", "border", "accent", "green", "amber", "red"];
  const BUILTIN_THEMES = [
    {
      id: "dark", name: "Dark", builtin: true, dark: true,
      colors: {
        bg: "#0f1419", "bg-elev": "#161b22", card: "#1c2333",
        border: "#2d333b", text: "#e6edf3", muted: "#8b949e",
        accent: "#4f8cff", green: "#3fb950", red: "#f85149",
        amber: "#d29922",
      },
    },
    {
      id: "light", name: "Light", builtin: true, dark: false,
      colors: {
        bg: "#f6f8fa", "bg-elev": "#ffffff", card: "#ffffff",
        border: "#d0d7de", text: "#1f2328", muted: "#59636e",
        accent: "#0969da", green: "#1a7f37", red: "#cf222e",
        amber: "#9a6700",
      },
    },
    {
      id: "nord", name: "Nord", builtin: true, dark: true,
      colors: {
        bg: "#2e3440", "bg-elev": "#3b4252", card: "#3b4252",
        border: "#4c566a", text: "#eceff4", muted: "#a7b1c2",
        accent: "#88c0d0", green: "#a3be8c", red: "#bf616a",
        amber: "#ebcb8b",
      },
    },
    {
      id: "dracula", name: "Dracula", builtin: true, dark: true,
      colors: {
        bg: "#282a36", "bg-elev": "#21222c", card: "#2f3141",
        border: "#44475a", text: "#f8f8f2", muted: "#a4a8bc",
        accent: "#bd93f9", green: "#50fa7b", red: "#ff5555",
        amber: "#ffb86c",
      },
    },
    {
      id: "gruvbox", name: "Gruvbox Dark", builtin: true, dark: true,
      colors: {
        bg: "#282828", "bg-elev": "#1d2021", card: "#32302f",
        border: "#504945", text: "#ebdbb2", muted: "#a89984",
        accent: "#fe8019", green: "#b8bb26", red: "#fb4934",
        amber: "#fabd2f",
      },
    },
    {
      id: "solarized-light", name: "Solarized Light", builtin: true, dark: false,
      colors: {
        bg: "#eee8d5", "bg-elev": "#fdf6e3", card: "#fdf6e3",
        border: "#dcd4ba", text: "#073642", muted: "#657b83",
        accent: "#268bd2", green: "#859900", red: "#dc322f",
        amber: "#b58900",
      },
    },
    {
      id: "tokyo-night", name: "Tokyo Night", builtin: true, dark: true,
      colors: {
        bg: "#1a1b2e", "bg-elev": "#16213e", card: "#1f2b47",
        border: "#2a3a5c", text: "#c0caf5", muted: "#565f89",
        accent: "#7aa2f7", green: "#9ece6a", red: "#f7768e",
        amber: "#e0af68",
      },
    },
    {
      id: "catppuccin", name: "Catppuccin Mocha", builtin: true, dark: true,
      colors: {
        bg: "#1e1e2e", "bg-elev": "#181825", card: "#313244",
        border: "#45475a", text: "#cdd6f4", muted: "#6c7086",
        accent: "#89b4fa", green: "#a6e3a1", red: "#f38ba8",
        amber: "#fab387",
      },
    },
    {
      id: "cyberpunk", name: "Cyberpunk", builtin: true, dark: true,
      colors: {
        bg: "#0d0d1a", "bg-elev": "#12122b", card: "#1a1a3e",
        border: "#2a2a60", text: "#e8e8ff", muted: "#7a7aaa",
        accent: "#00f5ff", green: "#39ff14", red: "#ff0055",
        amber: "#ffcc00",
      },
    },
    {
      id: "emerald", name: "Emerald Dark", builtin: true, dark: true,
      colors: {
        bg: "#0d1a14", "bg-elev": "#121f19", card: "#1a2e22",
        border: "#274031", text: "#d4f0dc", muted: "#6a9e7a",
        accent: "#34d475", green: "#22c55e", red: "#f56565",
        amber: "#f6ad55",
      },
    },
    {
      id: "rose-pine", name: "Rosé Pine", builtin: true, dark: true,
      colors: {
        bg: "#191724", "bg-elev": "#1f1d2e", card: "#26233a",
        border: "#393552", text: "#e0def4", muted: "#6e6a86",
        accent: "#c4a7e7", green: "#9ccfd8", red: "#eb6f92",
        amber: "#f6c177",
      },
    },
    {
      id: "midnight", name: "Midnight Glass", builtin: true, dark: true,
      colors: {
        bg: "#080c14", "bg-elev": "#0e1521", card: "#111c2e",
        border: "#1e2d47", text: "#dce8f8", muted: "#5a7499",
        accent: "#60a5fa", green: "#34d399", red: "#f87171",
        amber: "#fbbf24",
      },
    },
  ];

  function findTheme(id) {
    return state.allThemes.find((t) => t.id === id)
      || BUILTIN_THEMES.find((t) => t.id === id)
      || null;
  }

  // Personality (css/themes.css) for a theme: built-ins use their own id;
  // custom themes may name a built-in via "style", which the server stores.
  // Themes uploaded before that only have it in this browser's localStorage.
  const THEME_STYLE_KEY = "tuxwall-theme-styles";
  function themeStyleOf(theme) {
    let s = theme.style || (theme.builtin ? theme.id : "");
    if (!s) { try { s = JSON.parse(localStorage.getItem(THEME_STYLE_KEY) || "{}")[theme.id] || ""; } catch (err) { s = ""; } }
    return BUILTIN_THEMES.some((b) => b.id === s) ? s : "";
  }

  function applyThemeColors(theme) {
    const root = document.documentElement;
    THEME_COLOR_KEYS.forEach((k) => {
      root.style.setProperty(`--${k}`, theme.colors[k] || "");
    });
    document.body.classList.toggle("light-theme", theme.dark === false);
    root.dataset.theme = theme.id;
    root.dataset.themeStyle = themeStyleOf(theme);
  }

  function cacheTheme(theme) {
    try {
      localStorage.setItem(THEME_STORAGE_KEY, JSON.stringify({ id: theme.id, theme }));
    } catch (err) { }
  }

  function repaintCharts() {
    if (!state.activeView || document.hidden) return;
    if (state.activeView === "overview" && state.ovData) renderOverview(state.ovData);
    else if (state.activeView === "bandwidth" && state.bwData) renderBandwidth(state.bwData);
    else if (state.activeView === "security") {
      refreshSecurity();
      refreshSuricata();
      refreshZeek();
      refreshZeekQuic();
      refreshAide();
      refreshDeceptionIfVisible();
    } else if (state.activeView === "crowdsec") {
      refreshCrowdsec();
    }
  }

  // ---- Layout recovery ---------------------------------------------------
  // Anything measured while the login gate is up comes back 0x0, because
  // `body.locked > .layout` is display:none. Leaflet then caches that zero
  // size and never lays out tiles, and every chart's
  // `if (rect.width < 10) return` guard drops the frame with no retry
  // scheduled. Re-measure once the layout is back on screen.
  function remeasureLayout() {
    if (state.activeView === "overview") initOverviewMap();
    if (state.activeView === "security") initSecurityMap();
    [ovMap, secMap].forEach((m) => {
      if (!m) return;
      try { m.map.invalidateSize(); } catch (err) { /* map not on screen yet */ }
    });
    repaintCharts();
  }

  // Safety net for the whole bug class: watch the map containers and chart
  // canvases, and re-measure whenever one goes from zero-size back to
  // visible. Covers view switches and anything else that measures while
  // hidden, not just the login path.
  function observeSizeRecovery() {
    if (typeof ResizeObserver === "undefined") return;
    const wasZero = new WeakSet();
    const ro = new ResizeObserver((entries) => {
      let recovered = false;
      entries.forEach((e) => {
        const { width, height } = e.contentRect;
        if (width < 10 || height < 10) {
          wasZero.add(e.target);
        } else if (wasZero.has(e.target)) {
          wasZero.delete(e.target);
          recovered = true;
        }
      });
      // Redraws only touch canvas width/height attributes, never CSS box
      // size, so this cannot feed back into the observer.
      if (recovered) remeasureLayout();
    });
    ["ov-map", "sec-map"].forEach((id) => {
      const el = document.getElementById(id);
      if (el) ro.observe(el);
    });
    document.querySelectorAll("canvas.bw-canvas, canvas.pie-canvas")
      .forEach((c) => ro.observe(c));
  }

  async function applyTheme(id, opts) {
    const options = opts || {};
    const theme = findTheme(id);
    if (!theme) return false;
    state.activeTheme = theme.id;
    applyThemeColors(theme);
    cacheTheme(theme);
    if (options.persist !== false) {
      postJSON("/api/themes/active", { id: theme.id }).catch(() => {});
    }
    if (options.repaint !== false) repaintCharts();
    if (els.themeGrid) renderThemePicker();
    return true;
  }

  function renderThemePicker() {
    const themes = [...BUILTIN_THEMES, ...state.allThemes.filter((t) => !t.builtin)];
    els.themeGrid.innerHTML = themes.map((t) => `
      <div class="theme-card${t.id === state.activeTheme ? " active" : ""}" data-id="${esc(t.id)}" role="button" tabindex="0">
        <div class="theme-preview" aria-hidden="true" data-theme-style="${esc(themeStyleOf(t))}" style="${THEME_COLOR_KEYS.map((k) => `--${k}:${esc(t.colors[k] || "")}`).join(";")}">
          <span class="tp-side"><i></i><i></i><i></i></span><span class="tp-card"><span class="tp-glow"></span><span class="tp-kicker">System</span><span class="tp-val">97<small>%</small></span><span class="tp-bar"><i></i></span></span>
        </div>
        <div class="theme-swatches">
          ${THEME_SWATCH_KEYS.map((k) => `<span class="theme-swatch" style="background:${esc(t.colors[k] || "#777777")}"></span>`).join("")}
        </div>
        <div class="theme-name">${esc(t.name)}${t.id === state.activeTheme ? ' <span class="theme-check">&#10003;</span>' : ""}</div>
        <div class="theme-meta">${t.builtin ? "Built-in" : "Custom"} &middot; ${t.dark === false ? "Light" : "Dark"}</div>
        ${t.builtin ? "" : `<button type="button" class="theme-del" data-del="${esc(t.id)}" title="Delete theme" aria-label="Delete theme">${ICONS.delete}</button>`}
      </div>`).join("");
    const cur = findTheme(state.activeTheme);
    els.themeActiveHint.textContent = cur ? `${cur.name} (${cur.dark === false ? "light" : "dark"})` : "";
  }

  async function loadThemes() {
    try {
      const d = await fetchJSON("/api/themes");
      state.allThemes = d.themes || [];
      if (state.themeBootstrapped) {
        // The localStorage copy only avoids a flash on load. The server's
        // choice wins: pushing a stale cached theme back would overwrite a
        // newer selection made from another browser.
        if (d.active && d.active !== state.activeTheme && findTheme(d.active)) {
          await applyTheme(d.active, { persist: false });
          return;
        }
        renderThemePicker();
        return;
      }
      if (d.active && findTheme(d.active)) {
        await applyTheme(d.active, { persist: false });
        return;
      }
      renderThemePicker();
    } catch (err) {
      if (els.themeUploadMsg) els.themeUploadMsg.textContent = "Could not load themes: " + err.message;
    }
  }

  function populateRouterLocation() {
    if (state.routerLat != null && els.routerLat) els.routerLat.value = state.routerLat;
    if (state.routerLon != null && els.routerLon) els.routerLon.value = state.routerLon;
    if (els.routerLocMsg) els.routerLocMsg.textContent = "";
  }

  // ── Settings ▸ Avatar (stored locally per user/browser) ────────────────
  const AVATAR_KEY_PREFIX = "tuxwall-avatar:";
  let pendingAvatar = null;

  function avatarInitials() {
    const name = (state.username || "?").trim();
    return (name.slice(0, 1) || "?").toUpperCase();
  }

  function avatarStorageKey() {
    return AVATAR_KEY_PREFIX + (state.username || "");
  }

  function storedAvatar() {
    try { return localStorage.getItem(avatarStorageKey()) || ""; } catch (err) { return ""; }
  }

  function setMenuAvatar(src) {
    if (!els.userAvatarImg || !els.userAvatarInitials) return;
    if (src) {
      els.userAvatarImg.src = src;
      els.userAvatarImg.hidden = false;
      els.userAvatarInitials.hidden = true;
    } else {
      els.userAvatarImg.removeAttribute("src");
      els.userAvatarImg.hidden = true;
      els.userAvatarInitials.hidden = false;
      els.userAvatarInitials.textContent = avatarInitials();
    }
  }

  function setAvatarPreview(src) {
    if (!els.avatarPreviewImg || !els.avatarPreviewInitials) return;
    if (src) {
      els.avatarPreviewImg.src = src;
      els.avatarPreviewImg.hidden = false;
      els.avatarPreviewInitials.hidden = true;
    } else {
      els.avatarPreviewImg.removeAttribute("src");
      els.avatarPreviewImg.hidden = true;
      els.avatarPreviewInitials.hidden = false;
      els.avatarPreviewInitials.textContent = avatarInitials();
    }
  }

  function avatarMsg(text, err) {
    if (!els.avatarMsg) return;
    els.avatarMsg.textContent = text || "";
    els.avatarMsg.className = "muted avatar-msg" + (err ? " avatar-msg-err" : text ? " avatar-msg-ok" : "");
  }

  function refreshAvatarUI() {
    const src = storedAvatar();
    pendingAvatar = null;
    if (els.avatarFile) els.avatarFile.value = "";
    if (els.avatarSave) els.avatarSave.disabled = true;
    if (els.avatarRemove) els.avatarRemove.disabled = !src;
    setMenuAvatar(src);
    setAvatarPreview(src);
    avatarMsg("");
  }

  function bindAvatarSettings() {
    if (!els.avatarFile) return;
    els.avatarFile.addEventListener("change", () => {
      const file = els.avatarFile.files && els.avatarFile.files[0];
      if (!file) return;
      if (!file.type.startsWith("image/")) {
        avatarMsg("Choose a PNG, JPG or WebP image.", true);
        els.avatarFile.value = "";
        return;
      }
      if (file.size > 8 * 1024 * 1024) {
        avatarMsg("That image is over 8 MB — pick a smaller one.", true);
        els.avatarFile.value = "";
        return;
      }
      const reader = new FileReader();
      reader.onload = () => {
        const img = new Image();
        img.onload = () => {
          try {
            const side = Math.min(img.naturalWidth, img.naturalHeight);
            if (!side) throw new Error("empty image");
            const canvas = document.createElement("canvas");
            const out = 160;
            canvas.width = canvas.height = out;
            const ctx = canvas.getContext("2d");
            ctx.drawImage(img,
              (img.naturalWidth - side) / 2, (img.naturalHeight - side) / 2, side, side,
              0, 0, out, out);
            let data = canvas.toDataURL("image/webp", 0.86);
            if (!/^data:image\/webp/.test(data)) data = canvas.toDataURL("image/png");
            pendingAvatar = data;
            setAvatarPreview(data);
            els.avatarSave.disabled = false;
            els.avatarRemove.disabled = false;
            avatarMsg("Preview ready — choose Save avatar to apply it.");
          } catch (err) {
            avatarMsg("Could not process that image.", true);
          }
        };
        img.onerror = () => avatarMsg("Could not read that image.", true);
        img.src = reader.result;
      };
      reader.onerror = () => avatarMsg("Could not read that file.", true);
      reader.readAsDataURL(file);
    });

    els.avatarSave.addEventListener("click", () => {
      if (!pendingAvatar) return;
      try {
        localStorage.setItem(avatarStorageKey(), pendingAvatar);
      } catch (err) {
        avatarMsg("Could not save the avatar in this browser.", true);
        return;
      }
      setMenuAvatar(pendingAvatar);
      setAvatarPreview(pendingAvatar);
      pendingAvatar = null;
      els.avatarSave.disabled = true;
      els.avatarRemove.disabled = false;
      els.avatarFile.value = "";
      avatarMsg("Avatar saved in this browser.");
    });

    els.avatarRemove.addEventListener("click", () => {
      try { localStorage.removeItem(avatarStorageKey()); } catch (err) { /* ignore */ }
      refreshAvatarUI();
      avatarMsg("Avatar removed.");
    });
  }

  function setSettingsTab(pane) {
    document.querySelectorAll("#settings-subtabs .fw-subtab").forEach((b) =>
      b.classList.toggle("active", b.dataset.settingsPane === pane));
    document.querySelectorAll("#view-settings .fw-pane[data-settings-pane]").forEach((p) => {
      p.hidden = p.dataset.settingsPane !== pane;
    });
  }
  document.querySelectorAll("#settings-subtabs .fw-subtab").forEach((btn) => {
    btn.addEventListener("click", () => setSettingsTab(btn.dataset.settingsPane));
  });
  // Deep link into a Settings sub-tab (e.g. #settings/users). The click runs
  // after switchView's restore of the remembered sub-tab, and is remembered
  // itself. The former Settings > Threat tab lives on Security > Local now:
  // old links (#settings/threat, data-tw-settings="threat") land there; the
  // former Settings > Alerts is part of System > Alerts (3.4.3).
  function openSettingsPane(pane) {
    if (pane === "threat") {
      openSecurityPane("local", "dev-src-card");
      return;
    }
    if (pane === "alerts") {
      openAlertsPage("settings", { replace: true });
      return;
    }
    switchView("settings");
    if (history.replaceState) history.replaceState(null, "", "#settings");
    setTimeout(() => {
      const tab = document.querySelector(`#settings-subtabs .fw-subtab[data-settings-pane="${pane}"]`);
      if (tab) {
        tab.click();
        tab.scrollIntoView({ block: "nearest", inline: "nearest" });
      }
    }, 0);
  }
  window.twSettings = { open: openSettingsPane };

  // Deep link into a Security sub-tab (#security/local), optionally scrolled
  // to a card of that pane (devices.js: monitoring sources, threat feeds).
  function openSecurityPane(pane, cardId) {
    switchView("security");
    if (history.replaceState) history.replaceState(null, "", "#security");
    setTimeout(() => {
      const tab = document.querySelector(`#sec-subtabs .fw-subtab[data-sec-pane="${pane}"]`);
      if (tab) tab.click();
      const card = cardId && document.getElementById(cardId);
      if (card && !card.hidden) card.scrollIntoView({ block: "start", behavior: "smooth" });
      else if (tab) tab.scrollIntoView({ block: "nearest", inline: "nearest" });
    }, 0);
  }
  window.twSecurity = { open: openSecurityPane };

  function bindSettings() {
    bindAvatarSettings();
    bindAlertSettings();
    els.themeFormatSample.textContent = JSON.stringify({
      name: "My Theme",
      dark: false,
      style: "solarized-light",
      colors: {
        bg: "#f6f8fa", "bg-elev": "#ffffff", card: "#ffffff",
        border: "#d0d7de", text: "#1f2328", muted: "#59636e",
        accent: "#0969da", green: "#1a7f37", red: "#cf222e",
        amber: "#9a6700",
      },
    }, null, 2) + "\n\n\"style\" is optional: the id of a built-in theme whose look\n(surfaces, corners, glow, fonts, background) your colours inherit:\n" + BUILTIN_THEMES.map((b) => b.id).join(", ") + ".\nLeave it out to keep the classic look. The style is saved on\nthe server with the theme, so every browser shows it.";

    let themeHoverTimer = null;
    els.themeGrid.addEventListener("mouseover", (e) => {
      const card = e.target.closest(".theme-card");
      if (!card) return;
      clearTimeout(themeHoverTimer);
      themeHoverTimer = setTimeout(() => { const t = findTheme(card.dataset.id); if (t) applyThemeColors(t); }, 220);
    });
    els.themeGrid.addEventListener("mouseleave", () => {
      clearTimeout(themeHoverTimer);
      const t = findTheme(state.activeTheme);
      if (t) applyThemeColors(t);
    });

    els.themeGrid.addEventListener("click", async (e) => {
      const del = e.target.closest(".theme-del");
      if (del) {
        e.stopPropagation();
        const id = del.dataset.del;
        const t = findTheme(id);
        if (!(await window.twConfirm(`Delete custom theme "${t ? t.name : id}"?`))) return;
        del.disabled = true;
        try {
          await postJSON("/api/themes/delete", { id });
          if (state.activeTheme === id) await applyTheme("dark", { persist: false });
          await loadThemes();
          els.themeUploadMsg.textContent = "";
        } catch (err) {
          els.themeUploadMsg.textContent = "Delete failed: " + err.message;
          del.disabled = false;
        }
        return;
      }
      const card = e.target.closest(".theme-card");
      if (card && card.dataset.id !== state.activeTheme) {
        applyTheme(card.dataset.id);
      }
    });

    els.themeGrid.addEventListener("keydown", (e) => {
      if (e.key !== "Enter" && e.key !== " ") return;
      const card = e.target.closest(".theme-card");
      if (card && !e.target.closest(".theme-del")) {
        e.preventDefault();
        applyTheme(card.dataset.id);
      }
    });

    els.routerLocSave.addEventListener("click", async () => {
      const lat = (els.routerLat.value || "").trim();
      const lon = (els.routerLon.value || "").trim();
      if (!lat || !lon) {
        els.routerLocMsg.textContent = "Enter both latitude and longitude.";
        return;
      }
      els.routerLocSave.disabled = true;
      try {
        const d = await postJSON("/api/ui/router-location", { lat, lon });
        state.routerLat = Number(d.lat);
        state.routerLon = Number(d.lon);
        applyRouterTarget();
        els.routerLocMsg.textContent = "Location saved.";
      } catch (err) {
        els.routerLocMsg.textContent = err.message;
      } finally {
        els.routerLocSave.disabled = false;
      }
    });

    els.themeUploadBtn.addEventListener("click", async () => {
      const file = els.themeFile.files && els.themeFile.files[0];
      if (!file) {
        els.themeUploadMsg.textContent = "Choose a .json theme file first.";
        return;
      }
      let parsed;
      try {
        parsed = JSON.parse(await file.text());
      } catch (err) {
        els.themeUploadMsg.textContent = "Not valid JSON: " + err.message;
        return;
      }
      els.themeUploadBtn.disabled = true;
      try {
        const d = await postJSON("/api/themes/upload", { ...parsed, style: parsed && parsed.style ? String(parsed.style) : "" });
        if (parsed && parsed.style && d.theme && !d.theme.style) {
          try {
            const map = JSON.parse(localStorage.getItem(THEME_STYLE_KEY) || "{}");
            map[d.theme.id] = String(parsed.style);
            localStorage.setItem(THEME_STYLE_KEY, JSON.stringify(map));
          } catch (err) { }
        }
        els.themeUploadMsg.textContent = `Installed "${d.theme.name}". Click its card above to apply it.`;
        els.themeFile.value = "";
        await loadThemes();
      } catch (err) {
        els.themeUploadMsg.textContent = "Upload failed: " + err.message;
      } finally {
        els.themeUploadBtn.disabled = false;
      }
    });
  }

  // ── Sub-tab strips: tablist semantics, keyboard nav, scroll affordance ──
  // Each page wires its own click handler; this layers the missing ARIA and
  // arrow-key support on top without touching any of that.
  function ocSubtabStrips() { return document.querySelectorAll(".fw-subtabs"); }

  const SUBTAB_STORAGE_KEY = "tuxwall.subtabs";

  function tabPaneValue(tab) {
    if (!tab) return "";
    for (const [key, value] of Object.entries(tab.dataset)) {
      if (/Pane$/.test(key) && value) return value;
    }
    return "";
  }

  function tabStoreKey(strip) {
    const viewEl = strip.closest(".view");
    let view = viewEl ? viewEl.id.replace(/^view-/, "") : "global";
    if (viewEl && viewEl.dataset.pluginView) view = "plugin:" + viewEl.dataset.pluginView;
    return view + "::" + (strip.id || "tabs");
  }

  function readTabState() {
    try { return JSON.parse(localStorage.getItem(SUBTAB_STORAGE_KEY) || "{}") || {}; }
    catch (_) { return {}; }
  }

  function saveTabState(strip) {
    if (!strip) return;
    const pane = tabPaneValue(strip.querySelector(".fw-subtab.active"));
    if (!pane) return;
    try {
      const all = readTabState();
      all[tabStoreKey(strip)] = pane;
      localStorage.setItem(SUBTAB_STORAGE_KEY, JSON.stringify(all));
    } catch (_) { /* storage unavailable */ }
  }

  function restoreTabState(root) {
    const scope = root || document;
    const all = readTabState();
    scope.querySelectorAll(".fw-subtabs").forEach((strip) => {
      if (strip.closest("[hidden]") || strip.offsetParent === null) return;
      const wanted = all[tabStoreKey(strip)];
      if (!wanted) return;
      const tabs = [...strip.querySelectorAll(".fw-subtab")];
      const active = strip.querySelector(".fw-subtab.active");
      if (active && tabPaneValue(active) === wanted) return;
      const target = tabs.find((tab) => tabPaneValue(tab) === wanted);
      if (target) target.click();
    });
  }

  // Remember the active sub-tab whenever one is clicked (the page's own
  // handler runs first, then this bubble listener stores the resulting state).
  document.addEventListener("click", (e) => {
    const tab = e.target.closest(".fw-subtab");
    if (!tab) return;
    const strip = tab.closest(".fw-subtabs");
    if (strip) setTimeout(() => saveTabState(strip), 0);
  });

  function syncSubtabState() {
    ocSubtabStrips().forEach((strip) => {
      const tabs = [...strip.querySelectorAll(".fw-subtab")];
      let active = null;
      tabs.forEach((t) => {
        const on = t.classList.contains("active");
        if (on) active = t;
        t.setAttribute("aria-selected", on ? "true" : "false");
        t.tabIndex = on ? 0 : -1;        // roving tabindex
      });
      const scrollable = strip.scrollWidth > strip.clientWidth + 1;
      strip.classList.toggle("is-scrollable", scrollable);
      if (scrollable) {
        const atStart = strip.scrollLeft <= 1;
        const atEnd = strip.scrollLeft + strip.clientWidth >= strip.scrollWidth - 1;
        strip.classList.toggle("at-end", atEnd && !atStart);
        strip.classList.toggle("at-mid", !atEnd && !atStart);
      } else {
        strip.classList.remove("at-end", "at-mid");
      }

      // Sliding active pill — one element glides between the tabs.
      const ind = strip.querySelector(".fw-subtabs-ind");
      const laidOut = !!(active && active.offsetParent !== null && active.offsetWidth > 0);
      strip.classList.toggle("has-ind", laidOut);
      if (ind) {
        if (!laidOut) {
          ind.style.opacity = "0";
        } else {
          ind.style.width = active.offsetWidth + "px";
          ind.style.height = active.offsetHeight + "px";
          ind.style.transform = `translate(${active.offsetLeft}px, ${active.offsetTop}px)`;
          ind.style.opacity = "1";
        }
      }
      const wrapped = tabs.length > 1 &&
        tabs[0].offsetTop !== tabs[tabs.length - 1].offsetTop;
      strip.classList.toggle("is-wrapped", wrapped);

      // Keep the selected tab inside a scrollable strip.
      if (scrollable && active && laidOut) {
        const left = active.offsetLeft;
        const right = left + active.offsetWidth;
        const viewL = strip.scrollLeft;
        const viewR = viewL + strip.clientWidth;
        if (left < viewL + 8) strip.scrollLeft = Math.max(0, left - 8);
        else if (right > viewR - 8) strip.scrollLeft = right - strip.clientWidth + 8;
      }
    });
  }

  // Small stroke glyphs for the shared sub-tab strips, keyed by the tab's
  // pane value (data-*-pane). Kept in the same 24px/1.8 style as the nav
  // and action icon sets so the whole UI reads as one family.
  const SUBTAB_ICONS = {
    dynamic: '<path d="M3 12h3l2.5-6 5 12 2.5-6h5"/>',
    static: '<path d="M12 21s7-5.5 7-11a7 7 0 1 0-14 0c0 5.5 7 11 7 11z"/><circle cx="12" cy="10" r="2.5"/>',
    stats: '<path d="M4 20v-8M9.3 20V5M14.7 20v-6M20 20V9"/><path d="M3 20h18"/>',
    upstream: '<path d="M12 20V5M6.5 10.5 12 5l5.5 5.5"/>',
    ddns: '<path d="M20 11a8 8 0 0 0-14-5L4 8"/><path d="M4 3v5h5"/><path d="M4 13a8 8 0 0 0 14 5l2-2"/><path d="M20 21v-5h-5"/>',
    activity: '<path d="M4 20v-8M9.3 20V5M14.7 20v-6M20 20V9"/><path d="M3 20h18"/>',
    sources: '<path d="M12 3 3 7.2l9 4.2 9-4.2z"/><path d="M3 12l9 4.2 9-4.2M3 16.8 12 21l9-4.2"/>',
    rpz: '<path d="M12 3 5 6v6c0 4 3 7 7 9 4-2 7-5 7-9V6z"/>',
    whitelist: '<circle cx="12" cy="12" r="9"/><path d="m8.4 12.4 2.5 2.5 4.7-5"/>',
    rules: '<path d="M8 6h13M8 12h13M8 18h13"/><path d="M3.6 6h.01M3.6 12h.01M3.6 18h.01"/>',
    traffic: '<path d="M4 8h12l-3-3M20 16H8l3 3"/>',
    nat: '<path d="M16 3l4 4-4 4M20 7H4M8 21l-4-4 4-4M4 17h16"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-2.82 1.18V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.6 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.6h.09A1.65 1.65 0 0 0 10.6 3V3a2 2 0 0 1 4 0v.09A1.65 1.65 0 0 0 15.09 4.6a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9v.09A1.65 1.65 0 0 0 21 10.6h.09a2 2 0 0 1 0 4H21a1.65 1.65 0 0 0-1.6 1z"/>',
    attacks: '<circle cx="12" cy="12" r="8"/><path d="M12 2v3.4M12 18.6V22M2 12h3.4M18.6 12H22"/><circle cx="12" cy="12" r="2.4"/>',
    sensors: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4.6"/><circle cx="12" cy="12" r="1"/>',
    deception: '<path d="M2.5 13h19l-2.2-5.2H4.7z"/><path d="M6.3 13v3.1a2.2 2.2 0 0 0 4.4 0V13M13.3 13v3.1a2.2 2.2 0 0 0 4.4 0V13M8 13h8"/>',
    integrity: '<path d="M12 3 5 6v6c0 4 3 7 7 9 4-2 7-5 7-9V6z"/><path d="m9 12 2.1 2.1L15.4 10"/>',
    decisions: '<path d="M18 8a6 6 0 1 0-12 0c0 7-3 9-3 9h18s-3-2-3-9"/><path d="M13.7 21a2 2 0 0 1-3.4 0"/>',
    bouncers: '<path d="M4 21V4.2c0-.6.4-1 1-1h10.5L19 6v15M4 21h16M15.4 12h.01"/>',
    blocklist: '<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>',
    interfaces: '<circle cx="18" cy="5" r="2.5"/><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="19" r="2.5"/><path d="m8.3 10.8 7.4-4.4M8.3 13.2l7.4 4.4"/>',
    top: '<path d="M12 3v12M7.2 10.2 12 15l4.8-4.8M4 21h16"/>',
    clients: '<circle cx="9" cy="8" r="3.2"/><path d="M2.6 20a6.4 6.4 0 0 1 12.8 0M15.6 5.3a3.2 3.2 0 0 1 0 5.4M18.9 20a6.4 6.4 0 0 0-2.8-5.3"/>',
    status: '<path d="M4 18a9 9 0 1 1 16 0"/><path d="m12 13 4.5-4.5"/><circle cx="12" cy="13" r="1.3"/>',
    shaping: '<path d="M4 7h9M19 7h1M4 12h3M13 12h7M4 17h11M21 17h-1"/><circle cx="16" cy="7" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="17" r="2"/>',
    pools: '<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M12 6.5h6M12 17.5h6"/>',
    maintenance: '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94z"/>',
    appearance: '<path d="M12 3a9 9 0 0 0 0 18c1 0 1.7-.8 1.7-1.7 0-.5-.2-.9-.5-1.2-.3-.3-.4-.7-.4-1.1 0-1 .8-1.7 1.7-1.7H16a5 5 0 0 0 5-5c0-4.1-4-7.3-9-7.3z"/><circle cx="7.6" cy="11" r="1.15"/><circle cx="10" cy="7.6" r="1.15"/><circle cx="14.4" cy="7.6" r="1.15"/><circle cx="17" cy="11" r="1.15"/>',
    map: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.6 2.8 2.6 15.2 0 18M12 3c-2.6 2.8-2.6 15.2 0 18"/>',
    users: '<circle cx="12" cy="8" r="3.5"/><path d="M5.2 20a6.8 6.8 0 0 1 13.6 0"/>',
    avatar: '<circle cx="11" cy="9" r="3.4"/><path d="M4.8 20a6.2 6.2 0 0 1 12.4 0"/><path d="M19 3.5v5M16.5 6h5"/>',
    security: '<rect x="4" y="10" width="16" height="11" rx="2.2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 15v2.5"/>',
    threat: '<path d="M12 3 5 6v6c0 4 3 7 7 9 4-2 7-5 7-9V6z"/><path d="M12 8.5v4.2M12 15.8h.01"/>',
    local: '<rect x="2.5" y="4" width="14" height="10" rx="1.6"/><path d="M6.5 18.5h6M9.5 14v4.5"/><path d="M19.2 8a4.2 4.2 0 0 1 0 6M21.6 5.6a7.6 7.6 0 0 1 0 10.8"/>',
    alerts: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/>',
    archives: '<rect x="3" y="4" width="18" height="5" rx="1.5"/><path d="M5 9v9a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V9"/><path d="M10 13h4"/>',
    schedule: '<circle cx="12" cy="13" r="8"/><path d="M12 9v4l2.6 1.6M9.5 2.5h5M12 2.5V5"/>',
    restore: '<path d="M3 12a9 9 0 1 0 2.6-6.4L3 8"/><path d="M3 3v5h5"/><path d="M12 7.5V12l3 2"/>'
  };

  function subtabIconKey(tab) {
    for (const a of tab.attributes) {
      if (a.name.startsWith("data-") && a.name.endsWith("-pane")) return a.value;
    }
    return "";
  }

  function injectSubtabIcon(tab) {
    if (tab.querySelector(":scope > .tab-ic")) return;
    const key = subtabIconKey(tab);
    const body = SUBTAB_ICONS[key];
    if (!body) return;
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "tab-ic");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.innerHTML = body;
    tab.prepend(svg);
  }

  function initSubtabs() {
    ocSubtabStrips().forEach((strip) => {
      if (strip.dataset.tabsReady) return;
      strip.dataset.tabsReady = "1";
      strip.setAttribute("role", "tablist");
      strip.querySelectorAll(".fw-subtab").forEach((t) => {
        t.setAttribute("role", "tab");
        injectSubtabIcon(t);
      });
      if (!strip.querySelector(".fw-subtabs-ind")) {
        const ind = document.createElement("span");
        ind.className = "fw-subtabs-ind";
        ind.setAttribute("aria-hidden", "true");
        strip.prepend(ind);
      }
      strip.addEventListener("scroll", syncSubtabState, { passive: true });
      strip.addEventListener("keydown", (ev) => {
        if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(ev.key)) return;
        const tabs = [...strip.querySelectorAll(".fw-subtab")]
          .filter((t) => !t.disabled && t.offsetParent !== null);
        const cur = tabs.indexOf(document.activeElement);
        if (cur === -1) return;
        ev.preventDefault();
        const next = ev.key === "ArrowLeft" ? (cur - 1 + tabs.length) % tabs.length
                   : ev.key === "ArrowRight" ? (cur + 1) % tabs.length
                   : ev.key === "Home" ? 0 : tabs.length - 1;
        tabs[next].focus();
        tabs[next].click();
        tabs[next].scrollIntoView({ block: "nearest", inline: "nearest" });
      });
    });
    syncSubtabState();
  }

  document.addEventListener("click", (ev) => {
    if (ev.target.closest(".fw-subtab")) setTimeout(syncSubtabState, 0);
  });
  window.addEventListener("resize", syncSubtabState);

  // ── Uniform card headers: icon + title + subtitle ──────────────────
  const CARD_ICONS = {
    shield: '<path d="M12 2 20 5v6c0 5.2-3.4 8.7-8 11-4.6-2.3-8-5.8-8-11V5z"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c-5 5-5 13 0 18M12 3c5 5 5 13 0 18"/>',
    activity: '<path d="M3 12h4l2.5-6 5 12 2.5-6h4"/>',
    server: '<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M12 6.5h6M12 17.5h6"/>',
    network: '<circle cx="18" cy="5" r="2.5"/><circle cx="6" cy="12" r="2.5"/><circle cx="18" cy="19" r="2.5"/><path d="m8.3 10.8 7.4-4.4M8.3 13.2l7.4 4.4"/>',
    database: '<ellipse cx="12" cy="5" rx="8" ry="3"/><path d="M4 5v6c0 1.7 3.6 3 8 3s8-1.3 8-3V5"/><path d="M4 11v6c0 1.7 3.6 3 8 3s8-1.3 8-3v-6"/>',
    terminal: '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="m7 9 3 3-3 3M13 15h4"/>',
    archive: '<ellipse cx="12" cy="5" rx="7" ry="3"/><path d="M5 5v11c0 1.7 3.1 3 7 3s7-1.3 7-3V5"/><path d="M9 12h6"/>',
    users: '<circle cx="9" cy="8" r="3.2"/><path d="M2.6 20a6.4 6.4 0 0 1 12.8 0M15.6 5.3a3.2 3.2 0 0 1 0 5.4M18.9 20a6.4 6.4 0 0 0-2.8-5.3"/>',
    lock: '<rect x="4" y="10" width="16" height="11" rx="2.2"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 15v2.5"/>',
    refresh: '<path d="M20 11a8 8 0 0 0-14-5L4 8"/><path d="M4 3v5h5"/><path d="M4 13a8 8 0 0 0 14 5l2-2"/><path d="M20 21v-5h-5"/>',
    settings: '<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-2.82 1.18V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.6 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.6h.09A1.65 1.65 0 0 0 10.6 3V3a2 2 0 0 1 4 0v.09A1.65 1.65 0 0 0 15.09 4.6a1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9v.09A1.65 1.65 0 0 0 21 10.6h.09a2 2 0 0 1 0 4H21a1.65 1.65 0 0 0-1.6 1z"/>',
    wifi: '<path d="M2.5 8.5a15 15 0 0 1 19 0M5.5 12a10 10 0 0 1 13 0M8.8 15.5a5 5 0 0 1 6.4 0"/><circle cx="12" cy="19" r="1"/>',
    list: '<path d="M8 6h13M8 12h13M8 18h13M3.6 6h.01M3.6 12h.01M3.6 18h.01"/>',
    zap: '<path d="M13 2 4 14h6l-1 8 9-12h-6z"/>',
    cpu: '<rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v4M15 2v4M9 18v4M15 18v4M2 9h4M2 15h4M18 9h4M18 15h4"/>',
    clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    file: '<path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10l-7-7Z"/><path d="M13 3v7h7"/>',
    chart: '<path d="M4 20v-8M9.3 20V5M14.7 20v-6M20 20V9"/><path d="M3 20h18"/>',
    power: '<path d="M12 2v10"/><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/>',
    bell: '<path d="M18 8a6 6 0 0 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21h4"/>',
    map: '<path d="M20 10c0 6-8 12-8 12S4 16 4 10a8 8 0 1 1 16 0Z"/><circle cx="12" cy="10" r="2.6"/>',
    palette: '<path d="M12 3a9 9 0 0 0 0 18c1 0 1.7-.8 1.7-1.7 0-.5-.2-.9-.5-1.2-.3-.3-.4-.7-.4-1.1 0-1 .8-1.7 1.7-1.7H16a5 5 0 0 0 5-5c0-4.1-4-7.3-9-7.3z"/><circle cx="7.6" cy="11" r="1.15"/><circle cx="10" cy="7.6" r="1.15"/><circle cx="14.4" cy="7.6" r="1.15"/><circle cx="17" cy="11" r="1.15"/>',
    upload: '<path d="M12 16V4M7 9l5-5 5 5"/><path d="M4 16v3a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-3"/>',
    check: '<circle cx="12" cy="12" r="9"/><path d="m8 12 2.5 2.5L16 9"/>',
    route: '<path d="M16 3l4 4-4 4M20 7H4M8 21l-4-4 4-4M4 17h16"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-4-4"/>',
    download: '<path d="M12 3v12M7 10l5 5 5-5"/><path d="M4 21h16"/>',
    target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="2.4"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
    rss: '<path d="M5 19a2 2 0 1 0 0-4 2 2 0 0 0 0 4ZM5 11a8 8 0 0 1 8 8M5 5a14 14 0 0 1 14 14"/>',
    ban: '<circle cx="12" cy="12" r="9"/><path d="m5.6 5.6 12.8 12.8"/>',
    pin: '<path d="M20 10c0 6-8 12-8 12S4 16 4 10a8 8 0 1 1 16 0Z"/><circle cx="12" cy="10" r="2.6"/>',
    layers: '<path d="M12 3 3 7.5 12 12l9-4.5z"/><path d="m3 12 9 4.5 9-4.5M3 16.5 12 21l9-4.5"/>',
    usb: '<path d="M8 3h8v6H8z"/><path d="M6 9h12v7a4 4 0 0 1-4 4h-4a4 4 0 0 1-4-4z"/><path d="M10.5 5.5h.01M13.5 5.5h.01"/>'
  };
  const CARD_ICON_TITLES = {
    "System Health": "activity", "WAN": "globe", "LAN & DHCP": "network",
    "Services": "server", "Live Performance": "activity", "Attack Map": "target",
    "Top Talkers": "activity", "Suricata Alerts": "shield", "DNS": "globe",
    "Attacks by Country": "globe", "Memory": "cpu", "Traffic & Firewall": "activity",
    "Static IP Reservations": "pin", "Query Types": "chart", "Response Codes": "list",
    "Cache": "database", "Upstream DNS": "globe", "Dynamic DNS": "globe", "Update Log": "refresh",
    "RPZ Policies": "shield", "RPZ Feeds": "rss", "RPZ Activity": "activity",
    "Whitelist": "check", "Filter Rules": "shield", "Live View": "activity",
    "Port Forwarding": "route", "DMZ Clients": "shield", "Firewall Settings": "settings",
    "VLAN Interfaces": "network", "Inter-VLAN Routing Policies": "route",
    "Top Countries": "globe", "Top Attackers": "target", "Hits Over Time": "activity",
    "Zeek Notices": "file", "Devices": "users", "QUIC Connections": "activity",
    "Device threats": "shield", "Threat intelligence": "rss", "Device alerts": "bell",
    "Monitoring sources": "activity", "Silenced": "bell",
    "File Integrity (AIDE)": "shield", "Traffic Monitor": "activity",
    "Diagnose Blocked Traffic": "search", "WireGuard VPN": "lock", "Clients": "users",
    "Active Decisions": "shield", "Bouncers (Remediation Components)": "server",
    "Installed Plugins": "layers", "Available Plugins": "download",
    "Recent Alerts": "bell", "Custom Banlist": "ban", "Top Downloaders": "download",
    "System Info": "cpu", "Network Interfaces": "network", "DHCP Pools per Interface": "server",
    "System Services": "server", "Reboot": "power", "System Configuration Backup": "archive",
    "Theme": "palette", "Install a custom theme": "upload", "Your avatar": "users",
    "Router location": "map", "Attack map appearance": "map", "User Manager": "users",
    "Two-Factor Authentication": "lock", "Alerts & Notifications": "bell",
    "Monitored checks": "check", "Dynamic Leases": "users", "Local DNS Records": "globe",
    "Blocklist Sources": "list", "Blocked vs Answered Queries": "chart", "Most Blocked Domains": "ban",
    "Devices Blocked Most": "users", "Update History": "clock", "Create a backup": "archive", "All backups": "layers",
    "Automatic backups": "clock", "Retention": "layers", "USB copy": "usb", "Encryption": "lock",
    "Upload a backup": "upload", "Browse & restore": "search", "Backup age warning": "bell",
    "Sanitized export": "shield", "Backup activity": "list",
    "Tripwire status": "shield", "Tripwire settings": "settings", "Checks": "check", "Event history": "clock"
  };
  const CARD_SUBTITLES = {
    "Response Codes": "DNS response distribution",
    "Cache": "Resolver cache entries and mix",
    "Update Log": "Recent blocklist refresh results",
    "RPZ Policies": "Response Policy Zone rules",
    "RPZ Feeds": "Subscribed RPZ sources",
    "Whitelist": "Domains exempt from blocking",
    "Live View": "Live firewall packet activity",
    "Firewall Settings": "Logging and default policy",
    "VLAN Interfaces": "Tagged interfaces and addresses",
    "Inter-VLAN Routing Policies": "Allow or deny traffic between VLANs",
    "Suricata Alerts": "IDS detections in the last 24h",
    "File Integrity (AIDE)": "Baseline file change detection",
    "Traffic Monitor": "Live per-client traffic",
    "Diagnose Blocked Traffic": "Trace why a destination is blocked",
    "WireGuard VPN": "Tunnel status and peer handshakes",
    "Active Decisions": "Current CrowdSec bans",
    "Bouncers (Remediation Components)": "Remediation components connected to CrowdSec",
    "Recent Alerts": "Latest CrowdSec detections",
    "Network Interfaces": "Link state, MAC and addresses",
    "System Services": "Core router services and state",
    "Reboot": "Restart the gateway",
    "System Configuration Backup": "Snapshots and restore points",
    "Install a custom theme": "Add a JSON theme to the picker",
    "Two-Factor Authentication": "TOTP sign-in protection",
    "Dynamic Leases": "Active DHCP clients and lease status",
    "Local DNS Records": "Custom names served by Unbound",
    "Blocklist Sources": "Merged into Unbound as always-NXDOMAIN zones"
  };

  function cardIconFor(title) {
    if (CARD_ICON_TITLES[title]) return CARD_ICON_TITLES[title];
    const t = title.toLowerCase();
    if (/backup|archive/.test(t)) return "archive";
    if (/log|terminal/.test(t)) return "terminal";
    if (/ban/.test(t)) return "ban";
    if (/rule|policy|filter|firewall|dmz|integrity|whitelist|decision/.test(t)) return "shield";
    if (/dns|country|wan|globe/.test(t)) return "globe";
    if (/interface|vlan|network|routing/.test(t)) return "network";
    if (/user|client|device|avatar/.test(t)) return "users";
    if (/cache/.test(t)) return "database";
    if (/cpu|memory|system info/.test(t)) return "cpu";
    if (/alert|notification/.test(t)) return "bell";
    if (/download/.test(t)) return "download";
    if (/upload|install/.test(t)) return "upload";
    if (/theme/.test(t)) return "palette";
    if (/traffic|activity|monitor|performance|hits/.test(t)) return "activity";
    if (/wireguard|vpn|two-factor|lock/.test(t)) return "lock";
    if (/update|refresh/.test(t)) return "refresh";
    return "layers";
  }

  function cardIconSvg(title) {
    const body = CARD_ICONS[cardIconFor(title)] || CARD_ICONS.layers;
    return `<svg viewBox="0 0 24 24" aria-hidden="true">${body}</svg>`;
  }

  function enhanceCardHeads() {
    document.querySelectorAll(".view:not(#view-overview):not(#view-ai) .card > .card-head").forEach((head) => {
      if (head.dataset.headEnhanced) return;
      if (head.querySelector(":scope > .card-head-ico, :scope > .sec-ico, :scope > .log-ico, :scope > .sqm-ico, :scope > .dec-ico, :scope > .cban-ico, :scope > .upd-ico")) {
        head.dataset.headEnhanced = "1";
        return;
      }
      const h2 = head.querySelector(":scope > h2");
      if (!h2) return;
      const title = (h2.textContent || "").trim();
      if (!title) return;

      const ico = document.createElement("span");
      ico.className = "card-head-ico";
      ico.setAttribute("aria-hidden", "true");
      ico.innerHTML = cardIconSvg(title);

      const copy = document.createElement("div");
      copy.className = "card-head-copy";
      copy.appendChild(h2);

      const sub = head.querySelector(":scope > .muted, :scope > .card-head-note");
      if (sub) {
        copy.appendChild(sub);
      } else if (CARD_SUBTITLES[title]) {
        const s = document.createElement("span");
        s.className = "muted";
        s.textContent = CARD_SUBTITLES[title];
        copy.appendChild(s);
      }

      head.insertBefore(ico, head.firstChild);
      head.insertBefore(copy, ico.nextSibling);
      head.classList.add("card-head-ico");
      head.dataset.headEnhanced = "1";
    });
  }

  // ── Isolated plugin host ───────────────────────────────────────────
  const PLUGIN_NAV_ICONS = {
    wifi: '<path d="M2.5 8.5a15 15 0 0 1 19 0M5.5 12a10 10 0 0 1 13 0M8.8 15.5a5 5 0 0 1 6.4 0"/><circle cx="12" cy="19" r="1"/>',
    plug: '<path d="M9 3v3M15 3v3M7 6h10a2 2 0 0 1 2 2v4a7 7 0 0 1-14 0V8a2 2 0 0 1 2-2Z"/><path d="M12 18v3"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c-5 5-5 13 0 18M12 3c5 5 5 13 0 18"/>',
    server: '<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M12 6.5h6M12 17.5h6"/>'
  };
  const pluginHost = {
    list: [], meta: new Map(), registry: new Map(),
    mounted: new Set(), loaded: new Set()
  };

  function pluginActionIcon(name) {
    if (name === "trash") {
      return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 3h6l1 2h4v2H4V5h4l1-2Zm-3 6h12l-1 12H7L6 9Zm4 2v8h2v-8h-2Zm4 0v8h2v-8h-2Z"/></svg>';
    }
    if (name === "power") {
      return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M13 3h-2v10h2V3Zm4.83 2.17-1.42 1.42A6.92 6.92 0 0 1 19 12c0 3.87-3.13 7-7 7a6.995 6.995 0 0 1-4.42-12.42L6.17 5.17A8.932 8.932 0 0 0 3 12a9 9 0 0 0 18 0c0-2.74-1.23-5.18-3.17-6.83Z"/></svg>';
    }
    if (name === "config") {
      return '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M19.43 12.98c.04-.32.07-.65.07-.98s-.02-.66-.07-.98l2.11-1.65a.5.5 0 0 0 .12-.64l-2-3.46a.5.5 0 0 0-.61-.22l-2.49 1a7.3 7.3 0 0 0-1.69-.98l-.38-2.65A.5.5 0 0 0 14 2h-4a.5.5 0 0 0-.49.42l-.38 2.65c-.61.25-1.17.58-1.69.98l-2.49-1a.5.5 0 0 0-.61.22l-2 3.46a.5.5 0 0 0 .12.64l2.11 1.65c-.04.32-.07.65-.07.98s.02.66.07.98l-2.11 1.65a.5.5 0 0 0-.12.64l2 3.46a.5.5 0 0 0 .61.22l2.49-1c.52.4 1.08.73 1.69.98l.38 2.65A.5.5 0 0 0 10 22h4a.5.5 0 0 0 .49-.42l.38-2.65c.61-.25 1.17-.58 1.69-.98l2.49 1a.5.5 0 0 0 .61-.22l2-3.46a.5.5 0 0 0-.12-.64l-2.11-1.65ZM12 15.5A3.5 3.5 0 1 1 12 8a3.5 3.5 0 0 1 0 7.5Z"/></svg>';
    }
    return "";
  }

  function pluginNavSvg(name) {
    const body = PLUGIN_NAV_ICONS[name] || PLUGIN_NAV_ICONS.plug;
    return `<svg class="nav-icon" aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;
  }

  function pluginApi(id) {
    return {
      id,
      api: (action, payload) => postJSON(`/api/plugins/${encodeURIComponent(id)}/action`, { action, payload: payload || {} }),
      getConfig: () => fetchJSON(`/api/plugins/${encodeURIComponent(id)}/config`),
      saveConfig: (config) => postJSON(`/api/plugins/${encodeURIComponent(id)}/config`, { config }),
      esc,
      formatRelative,
      formatNumber,
      // help note at the top of a plugin pane (core 3.5.3+; plugins feature-detect it)
      helpNote: (o) => (typeof window.twHelpNote === "function" ? window.twHelpNote(Object.assign({}, o, { id: "plugin:" + id + "/" + ((o && o.id) || "page") })) : null)
    };
  }

  function mountPlugin(id) {
    const root = document.getElementById("plugin-root-" + id);
    const def = pluginHost.registry.get(id);
    if (!root) return;
    if (!def) {
      root.innerHTML = '<div class="plugin-loading muted">Loading plugin…</div>';
      return;
    }
    if (!pluginHost.mounted.has(id)) {
      pluginHost.mounted.add(id);
      if (typeof def.mount === "function") def.mount(root, pluginApi(id));
    } else if (typeof def.refresh === "function") {
      def.refresh(pluginApi(id));
    }
  }

  function loadPluginAssets(plugin) {
    if (pluginHost.loaded.has(plugin.id)) return;
    pluginHost.loaded.add(plugin.id);
    const base = `/api/plugins/${encodeURIComponent(plugin.id)}/asset/`;
    const css = document.createElement("link");
    css.rel = "stylesheet";
    css.href = base + "plugin.css";
    document.head.appendChild(css);
    const js = document.createElement("script");
    js.src = base + "plugin.js";
    js.defer = true;
    document.head.appendChild(js);
  }

  function clearPluginHost() {
    document.querySelectorAll("[data-plugin-nav]").forEach((el) => el.remove());
    document.querySelectorAll("[data-plugin-view]").forEach((el) => el.remove());
    pluginHost.meta.clear();
    pluginHost.mounted.clear();
  }

  async function loadPluginHost() {
    if (!isAdminUser()) return;
    let data = null;
    try { data = await fetchJSON("/api/plugins"); } catch (_) { return; }
    pluginHost.list = data.plugins || [];
    clearPluginHost();
    const settingsNav = document.querySelector('#main-nav [data-view="settings"]');
    const main = document.querySelector("main");
    pluginHost.list.filter((p) => p.enabled && p.nav && p.nav.label).forEach((p) => {
      pluginHost.meta.set(p.id, p);
      const viewName = "plugin:" + p.id;
      const nav = document.createElement("a");
      nav.className = "nav-item plugin-nav";
      nav.dataset.view = viewName;
      nav.dataset.pluginNav = p.id;
      nav.href = "#" + viewName;
      nav.innerHTML = `${pluginNavSvg(p.nav.icon)}<span>${esc(p.nav.label)}</span>`;
      nav.addEventListener("click", (e) => {
        e.preventDefault();
        switchView(viewName);
        if (history.replaceState) history.replaceState(null, "", "#" + viewName);
      });
      if (settingsNav && settingsNav.parentNode) settingsNav.parentNode.insertBefore(nav, settingsNav);
      else document.getElementById("main-nav").appendChild(nav);

      const view = document.createElement("section");
      view.className = "view plugin-view";
      view.id = "view-plugin-" + p.id;
      view.dataset.pluginView = p.id;
      view.hidden = true;
      view.innerHTML = `<div class="plugin-root" id="plugin-root-${esc(p.id)}"></div>`;
      if (main) main.insertBefore(view, document.getElementById("soon-card"));
      loadPluginAssets(p);
    });
    if (state.activeView && state.activeView.startsWith("plugin:")) {
      const id = state.activeView.slice(7);
      if (pluginHost.meta.has(id)) switchView(state.activeView);
      else switchView("overview");
    }
  }

  // ── Available plugins (project catalog) ────────────────────────────
  // Browses the published plugin catalog (regenerated by CI whenever
  // plugins/ on main changes); Install fetches the plugin source from
  // GitHub via the same install-from-GitHub flow as the manual modal.
  async function loadAvailablePlugins() {
    const card = document.getElementById("plugins-available-card");
    const listEl = document.getElementById("plugins-available-list");
    const statusEl = document.getElementById("plugins-available-status");
    if (!card || !listEl) return;
    card.hidden = false;
    let data = null;
    try { data = await fetchJSON("/api/plugins/available"); }
    catch (err) {
      statusEl.textContent = "Catalog unavailable";
      listEl.innerHTML = `<div class="plugin-empty muted">${esc(err.message)}</div>`;
      return;
    }
    if (!data.ok) {
      statusEl.textContent = "Catalog unavailable";
      listEl.innerHTML = `<div class="plugin-empty muted">${esc(data.error || "unreachable")}</div>`;
      return;
    }
    const entries = (data.plugins || []).filter((p) => p && p.id);
    if (!entries.length) {
      card.hidden = true;
      return;
    }
    statusEl.textContent = entries.length + (entries.length === 1 ? " plugin" : " plugins")
      + (data.cached ? " · cached" : "");
    listEl.innerHTML = entries.map((p) => `
      <div class="plugin-item">
        <div class="plugin-item-main">
          <div class="plugin-item-title">${esc(p.name || p.id)} <span class="plugin-version">${esc(p.version || "")}</span></div>
          <div class="plugin-item-desc">${esc(p.description || "")}</div>
          <div class="plugin-item-meta"><code>${esc(p.id)}</code>${p.url ? ` · <a href="${esc(p.url)}" target="_blank" rel="noopener">source</a>` : ""}</div>
        </div>
        <div class="plugin-item-actions">
          ${p.installed
            ? (p.update ? `<button class="btn btn-sm btn-primary" type="button" data-plugin-url="${esc(p.url || "")}" data-plugin-catalog-install="1">Update</button>` : '<span class="badge badge-ok">Installed</span>')
            : `<button class="btn btn-sm btn-primary" type="button" data-plugin-url="${esc(p.url || "")}" data-plugin-catalog-install="1">Install</button>`}
        </div>
      </div>`).join("");
  }

  function pluginUpdateSummary(d) {
    const cur = d.current || {}, nu = d.new || {}, ch = d.changes || {}, n = ch.counts || {};
    const short = (x) => (x ? String(x).slice(0, 12) : "none");
    const list = (label, arr, count) => (count ? `\n${label} (${count}): ${(arr || []).slice(0, 8).join(", ")}${count > 8 ? ", …" : ""}` : "");
    return `Update ${(d.plugin && d.plugin.name) || "plugin"} ${cur.version || "?"} → ${nu.version || "?"}?\n\n`
      + `Commit: ${short(cur.commit)} → ${short(nu.commit)}${nu.branch ? " (" + nu.branch + ")" : ""}\n`
      + `Content hash: ${short(cur.content_sha256)} → ${short(nu.content_sha256)}`
      + list("Changed", ch.changed, n.changed || 0) + list("Added", ch.added, n.added || 0) + list("Removed", ch.removed, n.removed || 0)
      + `\n\nThe new code is pinned to this commit and hash; settings are kept.`;
  }

  function bindPluginCatalogInstalls() {
    const listEl = document.getElementById("plugins-available-list");
    if (!listEl) return;
    listEl.addEventListener("click", async (e) => {
      const btn = e.target.closest("[data-plugin-catalog-install]");
      if (!btn) return;
      const url = btn.dataset.pluginUrl;
      if (!url) return;
      const label = btn.textContent;
      btn.disabled = true;
      btn.textContent = "Installing…";
      try {
        let d = await postJSON("/api/plugins/install", { url });
        if (!d.ok) throw new Error(d.error || "Install failed");
        if (d.confirm_required) {
          // Update of an installed plugin: show what would change (exact
          // commit + content hash) and install only that content.
          if (!(await window.twConfirm(pluginUpdateSummary(d)))) {
            btn.disabled = false;
            btn.textContent = label;
            return;
          }
          btn.textContent = "Updating…";
          d = await postJSON("/api/plugins/install", { url, commit: d.new.commit, confirm_sha256: d.new.content_sha256 });
          if (!d.ok) throw new Error(d.error || "Update failed");
        }
        await loadPluginsView();
        await loadAvailablePlugins();
        await loadPluginHost();
      } catch (err) {
        btn.disabled = false;
        btn.textContent = label;
        const row = btn.closest(".plugin-item");
        if (row) {
          let errEl = row.querySelector(".plugin-install-err");
          if (!errEl) {
            errEl = document.createElement("div");
            errEl.className = "login-error plugin-install-err";
            row.querySelector(".plugin-item-actions").appendChild(errEl);
          }
          errEl.textContent = err.message;
        }
      }
    });
  }

  async function loadPluginsView() {
    const listEl = document.getElementById("plugins-list");
    if (!listEl) return;
    let data = null;
    try { data = await fetchJSON("/api/plugins"); }
    catch (err) { listEl.innerHTML = `<div class="plugin-empty muted">${esc(err.message)}</div>`; return; }
    pluginHost.list = data.plugins || [];
    if (!pluginHost.list.length) {
      listEl.innerHTML = '<div class="plugin-empty muted">No plugins installed. Add one under <code>/etc/tuxwall/plugins</code>.</div>';
      return;
    }
    listEl.innerHTML = pluginHost.list.map((p) => {
      return `<div class="plugin-item${p.error ? " is-error" : ""}">
        <div class="plugin-item-main">
          <div class="plugin-item-title">${esc(p.name || p.id)} <span class="plugin-version">${esc(p.version || "")}</span></div>
          <div class="plugin-item-desc">${esc(p.error || p.description || "No description.")}</div>
          <div class="plugin-item-meta"><code>${esc(p.id)}</code> · ${p.enabled ? "enabled" : "disabled"}${p.web ? " · web view" : ""}${p.pin && p.pin.content_sha256 ? ` · pinned <code title="${esc(p.pin.content_sha256)}">${esc(p.pin.content_sha256.slice(0, 12))}</code>${p.pin.commit ? ` @ <code>${esc(p.pin.commit.slice(0, 10))}</code>` : ""}` : ""}</div>
        </div>
        <div class="plugin-item-actions">
          ${p.pin && ["unpinned", "mismatch", "invalid"].includes(p.pin.state) ? `<button class="btn btn-sm" data-plugin-repin="${esc(p.id)}" type="button" title="Review the files on disk, then pin them">Pin files</button>` : ""}
          ${(p.settings || []).length ? `<button class="icon-btn" data-plugin-settings="${esc(p.id)}" type="button" title="Settings" aria-label="Settings for ${esc(p.name || p.id)}">${pluginActionIcon("config")}</button>` : ""}
          <button class="icon-btn icon-btn-danger" data-plugin-uninstall="${esc(p.id)}" type="button" title="Uninstall plugin" aria-label="Uninstall ${esc(p.name || p.id)}">${pluginActionIcon("trash")}</button>
          <button class="icon-btn plugin-power${p.enabled ? " is-on" : " is-off"}" data-plugin-toggle="${esc(p.id)}" data-enabled="${p.enabled ? "1" : "0"}" type="button" title="${p.enabled ? "Disable" : "Enable"} plugin" aria-label="${p.enabled ? "Disable" : "Enable"} ${esc(p.name || p.id)}"${p.error ? " disabled" : ""}>${pluginActionIcon("power")}</button>
        </div>
      </div>`;
    }).join("");
    listEl.querySelectorAll("[data-plugin-toggle]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          await postJSON(`/api/plugins/${encodeURIComponent(btn.dataset.pluginToggle)}/enable`,
                         { enabled: btn.dataset.enabled !== "1" });
          await loadPluginsView();
          await loadPluginHost();
        } catch (err) {
          btn.disabled = false;
        }
      });
    });
    listEl.querySelectorAll("[data-plugin-repin]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const pid = btn.dataset.pluginRepin;
        btn.disabled = true;
        try {
          const q = await postJSON("/api/plugins/" + encodeURIComponent(pid) + "/pin", {});
          if (!q.ok) throw new Error(q.error || "Pin failed");
          const msg = `Pin the files of ${pid} as they are on disk now?\n\n`
            + `Content hash now: ${q.content_sha256.slice(0, 16)}\nPinned before: ${(q.pinned_sha256 || "none").slice(0, 16)}\n\n`
            + "Only do this after reviewing /etc/tuxwall/plugins/" + pid + " - pinned code runs on this router and in your browser session.";
          if (!(await window.twConfirm(msg))) { btn.disabled = false; return; }
          const d = await postJSON("/api/plugins/" + encodeURIComponent(pid) + "/pin", { confirm_sha256: q.content_sha256 });
          if (!d.ok) throw new Error(d.error || "Pin failed");
          await loadPluginsView();
          await loadPluginHost();
        } catch (err) {
          btn.disabled = false;
          window.twAlert("Pin failed: " + err.message);
        }
      });
    });
    listEl.querySelectorAll("[data-plugin-uninstall]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        const pid = btn.dataset.pluginUninstall;
        if (!(await window.twConfirm(`Uninstall ${pid}? This removes the plugin, its settings and any stored credentials. The plugin's nav entry disappears after the list reloads.`))) return;
        btn.disabled = true;
        try {
          const d = await postJSON("/api/plugins/" + encodeURIComponent(pid) + "/uninstall", {});
          if (!d.ok) throw new Error(d.error || "Uninstall failed");
          // leave the plugin view if we're on it
          if (state.activeView === "plugin:" + pid) switchView("system");
          await loadPluginsView();
          await loadAvailablePlugins();
          await loadPluginHost();
        } catch (err) {
          btn.disabled = false;
          window.twAlert("Uninstall failed: " + err.message);
        }
      });
    });
  }

  // ── Generic plugin settings dialog (manifest-schema driven) ───────
  // Lets ANY plugin be configured from Settings -> Plugins without
  // needing its own view - the signal-source archetype (no nav, no
  // web/) depends on this for configuration.
  function pluginSettingsFieldHtml(f, value, secretConfigured) {
    const key = esc(f.key || "");
    const label = esc(f.label || f.key || "");
    const help = f.help ? `<span class="muted" style="font-size:11px">${esc(f.help)}</span>` : "";
    if (f.type === "bool") {
      return `<label class="fw-field"><span>${label}</span>
        <span class="log-ctl" style="display:flex;align-items:center;gap:8px">
          <input type="checkbox" class="tw-toggle" data-psf="${key}" ${value ? "checked" : ""}>
          <span class="muted">${help ? "enabled" : ""}</span>
        </span>${help}</label>`;
    }
    if (f.type === "select") {
      const opts = (f.options || []).map((o) =>
        `<option value="${esc(o.value)}" ${String(value) === String(o.value) ? "selected" : ""}>${esc(o.label || o.value)}</option>`).join("");
      return `<label class="fw-field"><span>${label}</span>
        <select class="tw-select" data-psf="${key}">${opts}</select>${help}</label>`;
    }
    const type = f.type === "password" ? "password" : "text";
    const ph = f.secret && secretConfigured
      ? (f.placeholder || "configured - leave empty to keep")
      : (f.placeholder || "");
    return `<label class="fw-field"><span>${label}</span>
      <input type="${type}" data-psf="${key}" value="${esc(value || "")}"
        placeholder="${esc(ph)}" autocomplete="off" spellcheck="false">${help}</label>`;
  }

  async function openPluginSettings(pid) {
    const modal = document.getElementById("plugin-settings-modal");
    const box = document.getElementById("plugin-settings-fields");
    const title = document.getElementById("plugin-settings-title");
    const note = document.getElementById("plugin-settings-note");
    const msg = document.getElementById("plugin-settings-msg");
    if (!modal || !box) return;
    const p = (pluginHost.list || []).find((x) => x.id === pid);
    if (!p) return;
    title.textContent = (p.name || pid) + " — settings";
    note.textContent = p.description || "";
    // plugins without a page of their own describe themselves here (plugin.json "help")
    const oldHelp = modal.querySelector(".tw-help");
    if (oldHelp) oldHelp.remove();
    const h = p.help;
    if (h && h.summary && typeof window.twHelpNote === "function") {
      const hn = window.twHelpNote({ id: "plugin:" + pid, summary: h.summary, points: h.points || [], askText: h.ask || "",
        askContext: "System › Plugins › " + (p.name || pid) + " " + (p.version || "") + " (" + (p.enabled ? "enabled" : "disabled") + ")",
        helpAnchor: "t-plugins", onAsk: () => { modal.hidden = true; } });
      note.after(hn);
    }
    msg.hidden = true; msg.textContent = "";
    box.innerHTML = '<div class="muted" style="padding:12px 0">Loading…</div>';
    modal.hidden = false;
    let cfg = { config: {}, secret_configured: {} };
    try {
      cfg = await fetchJSON("/api/plugins/" + encodeURIComponent(pid) + "/config");
      if (!cfg.ok) throw new Error(cfg.error || "config unavailable");
    } catch (err) {
      box.innerHTML = `<div class="login-error">${esc(err.message)}</div>`;
      return;
    }
    const fields = (p.settings || []).filter((f) => f && f.key);
    if (!fields.length) {
      box.innerHTML = '<p class="muted">This plugin has no settings.</p>';
      return;
    }
    box.innerHTML = fields.map((f) =>
      pluginSettingsFieldHtml(f, (cfg.config || {})[f.key], (cfg.secret_configured || {})[f.key])
    ).join("");
    box.dataset.pid = pid;
  }

  function bindPluginSettings() {
    const modal = document.getElementById("plugin-settings-modal");
    const box = document.getElementById("plugin-settings-fields");
    const msg = document.getElementById("plugin-settings-msg");
    const save = document.getElementById("plugin-settings-save");
    if (!modal || !box) return;
    const close = () => { modal.hidden = true; };
    document.getElementById("plugin-settings-close").addEventListener("click", close);
    document.getElementById("plugin-settings-cancel").addEventListener("click", close);
    modal.addEventListener("click", (e) => { if (e.target === modal) close(); });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !modal.hidden) close();
    });
    // settings buttons on installed rows (delegated)
    const listEl = document.getElementById("plugins-list");
    if (listEl) {
      listEl.addEventListener("click", (e) => {
        const btn = e.target.closest("[data-plugin-settings]");
        if (!btn) return;
        openPluginSettings(btn.dataset.pluginSettings);
      });
    }
    save.addEventListener("click", async () => {
      const pid = box.dataset.pid;
      if (!pid) return;
      const fields = [...box.querySelectorAll("[data-psf]")];
      const config = {};
      fields.forEach((el) => {
        const key = el.dataset.psf;
        if (el.type === "checkbox") config[key] = el.checked;
        else config[key] = el.value;
      });
      save.disabled = true;
      msg.hidden = true;
      try {
        const d = await postJSON("/api/plugins/" + encodeURIComponent(pid) + "/config",
                                { config });
        if (!d.ok) throw new Error(d.error || "save failed");
        close();
        await loadPluginsView();
        await loadAvailablePlugins();
        await loadPluginHost();
      } catch (err) {
        msg.hidden = false;
        msg.textContent = err.message;
      } finally {
        save.disabled = false;
      }
    });
  }

  window.TuxWallPlugins = {
    register(id, def) {
      if (!id || !def) return;
      pluginHost.registry.set(id, def);
      if (state.activeView === "plugin:" + id) {
        mountPlugin(id);
        const viewEl = document.getElementById("view-plugin-" + id);
        setTimeout(() => restoreTabState(viewEl), 0);
      }
    },
    api: pluginApi
  };

  function switchView(view) {
    if (view === "plugins") {
      switchView("system");
      setSysTab("plugins");
      if (history.replaceState) history.replaceState(null, "", "#system");
      return;
    }
    document.querySelectorAll(".nav-item").forEach((i) => {
      i.classList.toggle("active", i.dataset.view === view);
    });
    const pluginId = view.startsWith("plugin:") ? view.slice(7) : "";
    const pluginView = pluginId ? document.getElementById("view-plugin-" + pluginId) : null;
    const pluginMeta = pluginId ? pluginHost.meta.get(pluginId) : null;
    els.title.textContent = pluginId
      ? ((pluginMeta && pluginMeta.name) || "Plugin")
      : (VIEW_TITLES[view] || "Dashboard");
    setTimeout(() => { initSubtabs(); syncSubtabState(); enhanceCardHeads(); }, 0);
    state.activeView = view;
    document.dispatchEvent(new CustomEvent("tw:view", { detail: { view } }));
    const implemented = view === "overview" || view === "clients" || view === "dns" || view === "domains" || view === "firewall" || view === "interfaces" || view === "security" || view === "wireguard" || view === "crowdsec" || view === "bandwidth" || view === "blocklists" || view === "system" || view === "backups" || view === "logs" || view === "settings" || view === "ai" || !!pluginView;
    document.querySelectorAll(".view").forEach((v) => { v.hidden = true; });
    document.querySelectorAll(".pie-canvas").forEach((c) => {
      const st = donutStates.get(c);
      if (st) st.wasVisible = false;
    });
    hidePieTip();
    if (implemented) {
      const viewEl = pluginId ? pluginView : document.getElementById("view-" + view);
      if (viewEl) viewEl.hidden = false;
      if (view === "overview") {
        initOverviewMap();
        refreshOverview({ force: true });
        setTimeout(() => { if (ovMap) ovMap.map.invalidateSize(); }, 60);
      }
      if (view === "firewall") { refreshFirewall(); refreshPortForward(); refreshDmz(); }
      if (view === "clients" && document.querySelector('#dhcp-subtabs [data-dhcp-pane="pools"].active')) refreshPools();
      if (view === "domains") refreshDomains();
      if (view === "security") {
        initSecurityMap();
        refreshSecurity();
        updateSecBanAvailability();
        refreshSuricata();
        refreshZeek();
        refreshZeekQuic();
      refreshAide();
      refreshDeceptionIfVisible();
            initTrafficMonitor();
        initDiagnose();
        setTimeout(() => { if (secMap) secMap.map.invalidateSize(); }, 60);
      }
      if (view === "crowdsec") {
        refreshCrowdsec();
        refreshCustomBlocklist();
      }
      if (view === "bandwidth") {
        refreshBandwidth();
        if (sqmVisible()) refreshSqm();
      }
      if (view === "blocklists") refreshBlocklists();
      if (view === "system") {
        refreshSystem();
        refreshUpdates();
        if (document.querySelector('#sys-subtabs [data-sys-pane="plugins"].active')) loadPluginsView();
      }
      if (view === "logs" && !isAdminUser()) {
        // /api/logs/** is admin-only server-side (raw service journals)
        stopLogTimer();
        if (els.logView) els.logView.textContent = "";
        if (els.logMeta) els.logMeta.textContent = "Service logs are available to administrators only.";
      } else if (view === "logs") {
        loadLogSources();
        startLogTimer();
      } else {
        stopLogTimer();
      }
      if (view === "wireguard") refreshWireguard();
      if (view === "backups") {
        refreshSystemBackups();
        refreshSystemBackupItems();
      }
      if (view === "settings") {
        loadThemes();
        populateRouterLocation();
        if (state.canManageUsers) loadUsers();
      }
      if (pluginId) mountPlugin(pluginId);
      els.soon.hidden = true;
      try { localStorage.setItem("tuxwall.view", view); } catch (_) { }
      setTimeout(() => restoreTabState(viewEl), 0);
      if (view === "ai" && window.__tuxwallAgentEnable) {
        window.__tuxwallAgentEnable();
      }
    } else {
      els.soon.hidden = false;
    }
  }

  // ================================================================
  // AI ASSISTANT
  // ================================================================
  (function aiChat() {
    // ── Agent mode (opencode terminal) ────────────────────────────────
    const agent = {
      enabled: false, sessionID: null, busy: false, pollTimer: null,
      tokens: 0, cost: 0, msgs: 0, model: "", booted: false,
      version: "", directory: "", vcs: null, placeholderTimer: null,
    };
    const elAgentSide = document.getElementById("ai-agent-side");
    const elAgentModel   = document.getElementById("agent-model-select");
    const elAgentNewSess = document.getElementById("agent-new-session");
    const elAgentStatus  = document.getElementById("agent-status");
    const elAgentSessBtn = document.getElementById("agent-sessions-btn");
    const elTerminal  = document.getElementById("oc-terminal");
    const elOcScreen  = document.getElementById("oc-screen");
    const elOcInput   = document.getElementById("oc-input");
    const elOcSend    = document.getElementById("oc-send");
    const elOcPopup   = document.getElementById("oc-popup");
    const elOcOverlay = document.getElementById("oc-overlay");
    const elOcModal   = document.getElementById("oc-modal");
    const elOcStatus  = document.getElementById("oc-statusbar");
    const elOcState   = document.getElementById("oc-agent-state");
    const elOcVer     = document.getElementById("oc-term-ver");
    const elOcVerSide = document.getElementById("oc-agent-version");
    const elOcMark    = document.getElementById("oc-prompt-mark");
    const elOcNote    = document.getElementById("oc-mode-note");

    // Authentic opencode TUI logo (packages/tui/src/logo.ts)
    const OC_LOGO = {
      left:  ["                   ", "█▀▀█ █▀▀█ █▀▀█ █▀▀▄", "█__█ █__█ █^^^ █__█", "▀▀▀▀ █▀▀▀ ▀▀▀▀ ▀~~▀"],
      right: ["             ▄     ", "█▀▀▀ █▀▀█ █▀▀█ █▀▀█", "█___ █__█ █__█ █^^^", "▀▀▀▀ ▀▀▀▀ ▀▀▀▀ ▀▀▀▀"],
    };
    const OC_SUGGESTIONS = [
      "Audit my firewall rules for anything risky",
      "Why is DNS resolution slow right now?",
      "Summarise today's Suricata alerts",
      "Which clients are using the most bandwidth?",
      "Is anything exposed to the WAN that shouldn't be?",
      "Check WireGuard peer handshakes",
    ];
    const OC_PLACEHOLDERS = OC_SUGGESTIONS.slice(0, 4);

    const OC_COMMANDS = [
      { cmd: "/new",      desc: "start a new session",                       alias: "/clear" },
      { cmd: "/sessions", desc: "list and switch sessions",                  alias: "/resume" },
      { cmd: "/undo",     desc: "undo last message and file changes" },
      { cmd: "/redo",     desc: "redo previously undone changes" },
      { cmd: "/compact",  desc: "compact the session context",               alias: "/summarize" },
      { cmd: "/share",    desc: "share session, get a link" },
      { cmd: "/unshare",  desc: "stop sharing the session" },
      { cmd: "/init",     desc: "analyze project and create AGENTS.md" },
      { cmd: "/abort",    desc: "abort the running task" },
      { cmd: "/clear",    desc: "start a new session (alias of /new)" },
      { cmd: "/models",   desc: "change the agent model" },
      { cmd: "/help",     desc: "show all commands" },
      { cmd: "/exit",     desc: "no-op — opencode is the only assistant",       alias: "/quit /q" },
    ];

    function agentUpdateStats() {
      const t = document.getElementById("agent-tokens");
      const c = document.getElementById("agent-cost");
      const m = document.getElementById("agent-msgs");
      if (t) t.textContent = agent.tokens.toLocaleString();
      if (c) c.textContent = agent.cost ? "$" + agent.cost.toFixed(4) : "$0.00";
      if (m) m.textContent = String(agent.msgs);
      ocRenderStatus();
    }

    // compact price/locality hint for model option labels
    function agentModelHint(m) {
      if (m.local) return "local";
      if (m.free) return /free/i.test(m.name || "") ? "" : "free";
      const c = m.cost;
      if (c && (c.input || c.output)) {
        const f = (n) => { n = Number(n) || 0; return n >= 10 ? String(Math.round(n)) : String(Math.round(n * 100) / 100); };
        return "$" + f(c.input) + "/$" + f(c.output);
      }
      return "";
    }
    const AGENT_CONNECT_OPT = "__connect__";
    let agentModelsLoading = null;
    function agentLoadModels(force) {
      if (!elAgentModel || (!force && elAgentModel.dataset.loaded === "1")) return Promise.resolve();
      if (agentModelsLoading) return agentModelsLoading;
      agentModelsLoading = agentFetchModels(force).finally(() => { agentModelsLoading = null; });
      return agentModelsLoading;
    }
    async function agentFetchModels(force) {
      const connectOpt = `<optgroup label="Providers"><option value="${AGENT_CONNECT_OPT}">Connect a provider…</option></optgroup>`;
      const prev = force ? (agent.model || elAgentModel.value) : "";
      try {
        const d = await fetchJSON("/api/agent/models");
        if (!d.ok || !d.models || !d.models.length) {
          elAgentModel.innerHTML = `<option value="">no models available</option>` + connectOpt;
          return;
        }
        const groups = {};
        d.models.forEach((m) => { (groups[m.provider] = groups[m.provider] || []).push(m); });
        // provider order from the server (built-in/free first); older servers: alphabetical
        const order = (d.groups && d.groups.length) ? d.groups : Object.keys(groups).sort().map((id) => ({ id, name: id }));
        const def = d.default || "";
        elAgentModel.innerHTML = order.filter((g) => groups[g.id]).map((g) =>
          `<optgroup label="${esc(g.name || g.id)}${g.local ? " (local)" : ""}">` + groups[g.id].map((m) => {
            const hint = agentModelHint(m);
            return `<option value="${esc(m.id)}" title="${esc(m.id)}">${esc(m.name)}${hint ? " · " + esc(hint) : ""}${m.id === def ? " (default)" : ""}</option>`;
          }).join("") + "</optgroup>").join("") + connectOpt;
        // preselect: current pick (on refresh), last-used (localStorage), else
        // the model opencode really uses (the configured one may be missing)
        const has = (id) => id && d.models.some((m) => m.id === id);
        const lastModel = localStorage.getItem("tuxwall.agent.model") || "";
        elAgentModel.value = has(prev) ? prev : has(lastModel) ? lastModel
          : has(def) ? def : has(d.configured) ? d.configured : d.models[0].id;
        agent.model = elAgentModel.value;
        agent.modelInfo = d;
        elAgentModel.dataset.loaded = "1";
        ocRenderStatus();
        twModelSubs.forEach((fn) => { try { fn(elAgentModel.value, "reload"); } catch (_) { } });
      } catch (_) {
        elAgentModel.innerHTML = `<option value="">failed to load models</option>` + connectOpt;
      }
    }
    function agentOpenModels(opts) {
      if (window.twModels) window.twModels.open(opts || {});
    }

    async function agentLoadBootInfo() {
      try {
        const d = await fetchJSON("/api/agent/config");
        if (d && d.ok !== false) {
          agent.version = d.version || "";
          agent.directory = d.directory || "";
          agent.vcs = d.vcs || null;
          const vt = agent.version ? "v" + agent.version.replace(/^v/, "") : "opencode";
          if (elOcVer) elOcVer.textContent = agent.version ? "v" + agent.version.replace(/^v/, "") : "";
          if (elOcVerSide) elOcVerSide.textContent = vt + " · tuxwall";
          // refresh the boot screen if it is still on screen
          const bv = document.getElementById("oc-boot-ver");
          const bd = document.getElementById("oc-boot-dir");
          if (bv) bv.textContent = vt;
          if (bd) bd.textContent = agent.directory || "/";
          ocRenderStatus();
        }
      } catch (_) { /* offline is shown by health check */ }
    }

    function agentSetEnabled() {
      // opencode is the only AI assistant — always enabled
      agent.enabled = true;
      if (elAgentSide) elAgentSide.hidden = false;
      if (elTerminal) elTerminal.hidden = false;
      agentCheckHealth();
      agentLoadModels();
      agentUpdateStats();
      if (!agent.booted) {
        agent.booted = true;
        const stored = twStoredSession();
        ocBootScreen(!!stored);
        agentLoadBootInfo();
        if (stored) ocLoadSession(stored);
      } else {
        twSyncPage();
      }
      if (elOcInput) setTimeout(() => elOcInput.focus(), 50);
    }

    async function agentCheckHealth() {
      if (!elAgentStatus) return;
      try {
        const d = await fetchJSON("/api/agent/status");
        elAgentStatus.textContent = d.ok ? "● agent online"
          : d.installed === false ? "● AI assistant not installed — run: " + (d.fix || "")
          : "● agent offline: " + (d.error || "") + (d.status ? " (HTTP " + d.status + ")" : "");
        elAgentStatus.title = d.detail || d.hint || "";
        elAgentStatus.className = "agent-status" + (d.ok ? " agent-on" : " agent-off");
      } catch (err) {
        elAgentStatus.textContent = "● agent offline";
        elAgentStatus.className = "agent-status agent-off";
      }
    }


    // ── terminal render helpers ─────────────────────────────────────
    function ocScroll() { if (elOcScreen) elOcScreen.scrollTop = elOcScreen.scrollHeight; }

    function ocLine(text, cls) {
      const el = document.createElement("div");
      el.className = "oc-line" + (cls ? " " + cls : "");
      el.textContent = text == null ? "" : String(text);
      if (elOcScreen) elOcScreen.appendChild(el);
      ocScroll();
      return el;
    }

    function ocBlock(text, cls) {
      const el = document.createElement("div");
      el.className = "oc-tool-out" + (cls ? " " + cls : "");
      el.textContent = text == null ? "" : String(text);
      if (elOcScreen) elOcScreen.appendChild(el);
      ocScroll();
      return el;
    }

    function ocDiffBlock(diffText) {
      const el = document.createElement("div");
      el.className = "oc-tool-out oc-diff";
      (String(diffText || "").split("\n")).forEach((ln) => {
        const span = document.createElement("span");
        if (/^\+/.test(ln) && !/^\+\+\+/.test(ln)) span.className = "oc-add";
        else if (/^-/.test(ln) && !(/^---/.test(ln))) span.className = "oc-del";
        else if (/^@@/.test(ln)) span.className = "oc-hunk";
        span.textContent = ln || " ";
        el.appendChild(span);
      });
      if (elOcScreen) elOcScreen.appendChild(el);
      ocScroll();
      return el;
    }

    function ocTime() {
      const d = new Date();
      return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0");
    }

    function ocLogoHTML() {
      // faithful to the TUI: "open" muted, "code" bright+bold, one column
      // between the halves. _ ^ , are block equivalents; ~ is the TUI's
      // shadow cell (a dim ▀) - drawing it solid closed the "n" into an "o".
      const fix = (s) => esc(s.replace(/_/g, " ").replace(/\^/g, "▀").replace(/,/g, "▄"))
        .replace(/~/g, '<span class="oc-sh">▀</span>');
      let html = "";
      for (let i = 0; i < OC_LOGO.left.length; i++) {
        html += `<span class="oc-l">${fix(OC_LOGO.left[i])}</span> <span class="oc-r">${fix(OC_LOGO.right[i])}</span>\n`;
      }
      return html;
    }

    function ocBootScreen(keepSession) {
      if (!elOcScreen) return;
      if (!keepSession) { agent.sessionID = null; agent.tokens = 0; agent.cost = 0; agent.msgs = 0; twSetSession(null, "page"); }
      elOcScreen.innerHTML = "";
      const boot = document.createElement("div");
      boot.className = "oc-boot";
      // opencode 2.x returns the branch as an object ({} outside a repo)
      const vb = agent.vcs && agent.vcs.branch;
      const vbName = typeof vb === "string" ? vb : (vb && typeof vb.name === "string" ? vb.name : "");
      const vcsBit = vbName ? ` <b>${esc(vbName)}</b>` : "";
      boot.innerHTML = `
        <div class="oc-logo">${ocLogoHTML()}</div>
        <div class="oc-boot-meta">
          <span class="oc-bootline">version   <b id="oc-boot-ver">${esc(agent.version ? "v" + agent.version.replace(/^v/, "") : "…")}</b></span>
          <span class="oc-bootline">directory <b id="oc-boot-dir">${esc(agent.directory || "/")}</b>${vcsBit}</span>
          <span class="oc-bootline">host      <b>tuxwall gateway</b> · agent mode · build</span>
        </div>
        <div class="oc-boot-tips">
          <span class="oc-tip">type <b>/</b> for commands — <b>!</b> runs shell — <b>@</b> mentions files</span><br>
          <span class="oc-tip"><b>/help</b> lists everything the terminal can do</span>
        </div>`;
      elOcScreen.appendChild(boot);
      if (elOcState) { elOcState.textContent = "idle"; elOcState.className = "oc-term-badge"; }
      agentUpdateStats();
      ocStartPlaceholders();
    }

    function ocStartPlaceholders() {
      if (agent.placeholderTimer) clearInterval(agent.placeholderTimer);
      let idx = 0;
      if (!elOcInput) return;
      elOcInput.placeholder = OC_PLACEHOLDERS[0];
      agent.placeholderTimer = setInterval(() => {
        if (!agent.enabled || !elOcInput || document.activeElement === elOcInput) return;
        idx = (idx + 1) % OC_PLACEHOLDERS.length;
        elOcInput.placeholder = OC_PLACEHOLDERS[idx];
      }, 4000);
    }

    function ocSetState(st) {
      if (!elOcState) return;
      elOcState.textContent = st;
      elOcState.className = "oc-term-badge" + (st === "busy" ? " oc-busy" : st === "error" ? " oc-error" : "");
      ocRenderStatus();
    }

    function ocRenderStatus() {
      if (!elOcStatus) return;
      const perms = document.querySelectorAll(".oc-perm:not(.oc-question):not(.oc-approved):not(.oc-denied)").length;
      const dir = agent.directory || "/";
      // opencode 2.x returns the branch as an object ({} outside a repo)
      const vb = agent.vcs && agent.vcs.branch;
      const branch = typeof vb === "string" ? vb : (vb && typeof vb.name === "string" ? vb.name : "");
      const git = branch ? " · git(" + branch + ")" : "";
      const model = (elAgentModel && elAgentModel.value) ? elAgentModel.value : agent.model || "";
      elOcStatus.innerHTML =
        `<span class="oc-sb-dir">${esc(dir)}${esc(git)}</span>` +
        `<span class="oc-sb-right">` +
        (perms ? `<span class="oc-sb-perms">${perms} Permission${perms > 1 ? "s" : ""}</span>` : "") +
        (model ? `<span class="oc-sb-model">${esc(model)}</span>` : "") +
        `<span class="oc-sb-tokens">${agent.tokens.toLocaleString()} tokens</span>` +
        `<span class="oc-sb-ok">${agent.msgs} msg</span>` +
        `</span>`;
    }

    function ocUserMsg(text) {
      const el = document.createElement("div");
      el.className = "oc-msg oc-msg-user";
      el.innerHTML = `
        <div class="oc-msg-head">
          <span class="oc-msg-role">user</span>
          <span class="oc-msg-time">${ocTime()}</span>
        </div>
        <div class="oc-msg-body"></div>`;
      const ctx = twParseContext(text);
      const msgBody = el.querySelector(".oc-msg-body");
      msgBody.textContent = ctx.text;
      if (ctx.context) {
        const chip = document.createElement("span");
        chip.className = "tw-ctx-chip";
        chip.title = "Page context sent with this question";
        chip.textContent = ctx.context;
        msgBody.insertBefore(chip, msgBody.firstChild);
      }
      if (elOcScreen) elOcScreen.appendChild(el);
      ocScroll();
      return el;
    }

    function ocAgentMsg(model) {
      const el = document.createElement("div");
      el.className = "oc-msg oc-msg-agent";
      el.innerHTML = `
        <div class="oc-msg-head">
          <span class="oc-msg-role">opencode</span>
          <span class="oc-msg-meta">${esc(model || "")}</span>
          <span class="oc-msg-time">${ocTime()}</span>
          <span class="oc-msg-tokens oc-msg-tok-v"></span>
        </div>
        <div class="oc-msg-body"></div>`;
      if (elOcScreen) elOcScreen.appendChild(el);
      ocScroll();
      return el;
    }

    function ocToolInfo(part) {
      const name = part.tool || (part.type || "").replace(/^tool\./, "") || "tool";
      const st = part.state || {};
      const input = st.input || part.input || {};
      let detail = "";
      if (input.command) detail = input.command;
      else if (input.filePath) detail = input.filePath;
      else if (input.path) detail = input.path;
      else if (input.pattern) detail = input.pattern;
      else if (input.query) detail = input.query;
      else if (input.url) detail = input.url;
      if (!detail && st.title) detail = st.title;
      const pretty = {
        bash: "Bash", shell: "Bash", read: "Read", edit: "Edit", write: "Write", glob: "Glob",
        grep: "Grep", list: "List", webfetch: "Web Fetch", websearch: "Web Search",
        todowrite: "Todo", "todo-write": "Todo", "todo-read": "Todo", task: "Task",
        ask: "Ask", multiedit: "Multi Edit", question: "Question",
      }[String(name).toLowerCase()] || name.charAt(0).toUpperCase() + name.slice(1);
      return { name, pretty, detail, st };
    }

    // live tool rows keyed by part id — like the TUI's └─ tool lines
    const ocToolEls = new Map();
    const ocToolGroups = new Map();

    function ocUpdateToolGroup(group) {
      if (!group) return;
      const entries = group.entries;
      const counts = new Map();
      let running = false, error = false;
      entries.forEach((entry) => {
        const nm = entry.pretty || "Tool";
        counts.set(nm, (counts.get(nm) || 0) + 1);
        if (["running", "streaming", "pending"].includes(entry.status)) running = true;
        if (entry.status === "error") error = true;
      });
      const n = entries.length;
      const state = running ? "running" : (error ? "error" : "done");
      group.countEl.textContent = `${n} tool call${n === 1 ? "" : "s"}`;
      const names = [...counts.entries()]
        .map(([name, count]) => count > 1 ? `${name} ×${count}` : name);
      const shown = names.slice(0, 4);
      group.namesEl.textContent = shown.join(", ") + (names.length > 4 ? ` +${names.length - 4}` : "");
      group.stateEl.textContent = state;
      group.stateEl.className = "oc-tools-state " + (state === "running" ? "oc-running" : state === "error" ? "oc-error" : "oc-done");
      group.head.setAttribute("aria-label", `${n} tool call${n === 1 ? "" : "s"}, ${state}`);
    }

    function ocToolGroupFor(beforeEl) {
      let group = ocToolGroups.get(beforeEl);
      if (group) return group;
      const el = document.createElement("div");
      el.className = "oc-tools";
      const head = document.createElement("button");
      head.type = "button";
      head.className = "oc-tools-head";
      head.setAttribute("aria-expanded", "false");
      head.innerHTML = `<span class="oc-tools-caret" aria-hidden="true">▸</span><span class="oc-tools-count"></span><span class="oc-tools-names"></span><span class="oc-tools-state"></span>`;
      const body = document.createElement("div");
      body.className = "oc-tools-body";
      body.hidden = true;
      head.addEventListener("click", () => {
        body.hidden = !body.hidden;
        head.setAttribute("aria-expanded", body.hidden ? "false" : "true");
        const caret = head.querySelector(".oc-tools-caret");
        if (caret) caret.textContent = body.hidden ? "▸" : "▾";
        ocScroll();
      });
      el.appendChild(head);
      el.appendChild(body);
      if (elOcScreen) elOcScreen.insertBefore(el, beforeEl);
      group = {
        el, head, body, entries: [],
        countEl: head.querySelector(".oc-tools-count"),
        namesEl: head.querySelector(".oc-tools-names"),
        stateEl: head.querySelector(".oc-tools-state"),
      };
      ocToolGroups.set(beforeEl, group);
      return group;
    }

    function ocToolRow(part, afterEl, beforeEl) {
      // Key stability matters: one row per TOOL CALL, updated in place
      // across its lifecycle phases. Without part.id, include the name
      // (stable across phases) in the fallback key, or each lifecycle
      // event renders as a fresh stacked row.
      const key = part.id || (part.type + ":" + (part.name || "") + ":" + JSON.stringify(part.input || {}).slice(0, 60));
      let entry = ocToolEls.get(key);
      if (!entry) {
        const info = ocToolInfo(part);
        const wrap = document.createElement("div");
        wrap.className = "oc-tool";
        const row = document.createElement("div");
        row.className = "oc-tool-row";
        row.innerHTML = `<span class="oc-tool-name"></span><span class="oc-tool-detail"></span><span class="oc-tool-state"></span>`;
        const out = document.createElement("div");
        out.className = "oc-tool-out";
        out.hidden = true;
        row.addEventListener("click", () => { out.hidden = !out.hidden; ocScroll(); });
        wrap.appendChild(row);
        wrap.appendChild(out);
        entry = { wrap, row, out, key, pretty: info.pretty, status: "pending", group: null };
        if (elOcScreen) {
          // beforeEl: keep the collapsed tool group ABOVE the assistant
          // message so the summary always renders last (bottom), like the
          // opencode TUI.
          if (beforeEl && beforeEl.parentNode === elOcScreen) {
            const group = ocToolGroupFor(beforeEl);
            group.body.appendChild(wrap);
            group.entries.push(entry);
            entry.group = group;
          } else if (afterEl && afterEl.parentNode === elOcScreen) {
            elOcScreen.insertBefore(wrap, afterEl.nextSibling);
          } else {
            elOcScreen.appendChild(wrap);
          }
        }
        ocToolEls.set(key, entry);
      }
      ocToolUpdate(entry, part);
      ocScroll();
      return entry;
    }

    function ocToolUpdate(entry, part) {
      const info = ocToolInfo(part);
      const nameEl = entry.row.querySelector(".oc-tool-name");
      const detailEl = entry.row.querySelector(".oc-tool-detail");
      const stateEl = entry.row.querySelector(".oc-tool-state");
      nameEl.textContent = info.pretty;
      detailEl.textContent = info.detail ? info.detail.slice(0, 120) : "";
      const status = (info.st.status || "pending").toLowerCase();
      entry.pretty = info.pretty;
      entry.status = status;
      if (status === "running" || status === "streaming") {
        stateEl.className = "oc-tool-state oc-running";
        stateEl.innerHTML = `<span class="oc-spinner">⠋</span> running`;
      } else if (status === "completed" || status === "done") {
        stateEl.className = "oc-tool-state oc-done";
        stateEl.textContent = "done";
      } else if (status === "error") {
        stateEl.className = "oc-tool-state oc-error";
        stateEl.textContent = "error";
      } else {
        stateEl.className = "oc-tool-state oc-pending";
        stateEl.textContent = "pending";
      }
      const diff = (info.st.meta && info.st.meta.diff) || info.st.diff ||
        (info.st.output && info.st.output.diff);
      const output = info.st.output != null && typeof info.st.output !== "object" ? info.st.output : "";
      const err = info.st.error || "";
      if (diff) {
        entry.out.classList.add("oc-diff");
        entry.out.innerHTML = "";
        String(diff).split("\n").forEach((ln) => {
          const span = document.createElement("span");
          if (/^\+/.test(ln) && !/^\+\+\+/.test(ln)) span.className = "oc-add";
          else if (/^-/.test(ln) && !(/^---/.test(ln))) span.className = "oc-del";
          else if (/^@@/.test(ln)) span.className = "oc-hunk";
          span.textContent = ln || " ";
          entry.out.appendChild(span);
        });
        entry.out.hidden = false;
      } else if (err) {
        entry.out.classList.remove("oc-diff");
        entry.out.textContent = err;
        entry.out.hidden = false;
      } else if (output) {
        entry.out.classList.remove("oc-diff");
        entry.out.textContent = String(output).slice(0, 8000);
        // Keep successful tool output collapsed so a long agent turn stays a
        // compact list of calls; click the row to expand it.
        entry.out.hidden = true;
        entry.row.title = "Click to show tool output";
      }
      ocUpdateToolGroup(entry.group);
    }

    // ── permission cards (TUI style: y / a / n) ─────────────────────
    async function agentReply(requestID, response, btn) {
      btn.disabled = true;
      try {
        await postJSON("/api/agent/permission/reply", { requestID, response });
        const card = btn.closest(".oc-perm");
        if (card) ocPermResolve(card, response === "reject" ? "denied" : "approved");
        twEmit({ type: "tw.permission.resolved", properties: { requestID, note: response === "reject" ? "denied" : "approved" } });
      } catch (err) {
        // The request was already resolved server-side (duplicate card from
        // a re-render, or auto-allowed by an earlier "always"): settle the
        // card instead of erroring so the turn can move on.
        if (/not found|already/i.test(err.message || "")) {
          const card = btn.closest(".oc-perm");
          if (card) ocPermResolve(card, "already answered");
          return;
        }
        btn.disabled = false;
        btn.textContent = "Error: " + err.message;
      }
    }

    // collapse a resolved permission card to a one-line note, then remove it
    // so resolved cards don't pile up and bury the agent's response
    // opencode's TUI asks one thing at a time. The web terminal appended every
    // pending request full-size, so a turn with ten questions buried the
    // console. Only the front request stays interactive; the rest collapse to
    // one-line placeholders and promote as each is answered.
    function ocPermPending() {
      return [...document.querySelectorAll(".oc-perm")].filter(
        (c) => !c.dataset.resolved &&
               !c.classList.contains("oc-approved") &&
               !c.classList.contains("oc-denied"));
    }

    function ocPermQueueUpdate() {
      const pending = ocPermPending();
      pending.forEach((card, i) => {
        card.classList.toggle("oc-perm-active", i === 0);
        card.classList.toggle("oc-perm-queued", i > 0);
      });
      document.querySelectorAll(".oc-perm-badge").forEach((b) => b.remove());
      const active = pending[0];
      const waiting = pending.length - 1;
      if (active && waiting > 0) {
        const head = active.querySelector(".oc-perm-head");
        if (head) {
          const badge = document.createElement("span");
          badge.className = "oc-perm-badge";
          badge.textContent = `+${waiting} waiting`;
          head.appendChild(badge);
        }
      }
    }

    function ocPermResolve(card, note) {
      if (!card || card.dataset.resolved) return;
      card.dataset.resolved = "1";
      card.classList.add(note === "denied" || note === "cancelled" ? "oc-denied" : "oc-approved");
      const head = card.querySelector(".oc-perm-head");
      if (head) card.innerHTML = `<div class="oc-perm-head oc-perm-done">${head.textContent} — ${esc(note)}</div>`;
      card.classList.add("oc-perm-collapse");
      card.classList.remove("oc-perm-active", "oc-perm-queued");
      ocPermQueueUpdate();                 // promote the next request now
      ocRenderStatus();
      setTimeout(() => { card.remove(); ocPermQueueUpdate(); ocRenderStatus(); }, 1500);
    }

    // A permission card is a decision prompt, not a file viewer. Long diffs
    // collapse behind a one-line summary so the Allow/Reject buttons stay on
    // screen - on a 1366x768 laptop the old card filled 72% of the terminal.
    const OC_DIFF_INLINE_MAX = 12;      // lines shown without asking

    function ocPermDiffBlock(diffText) {
      const lines = String(diffText || "").split("\n");
      let adds = 0, dels = 0, file = "";
      for (const ln of lines) {
        if (/^\+\+\+\s/.test(ln)) { file = ln.replace(/^\+\+\+\s+b?\/?/, "").trim() || file; continue; }
        if (/^---\s/.test(ln)) { if (!file) file = ln.replace(/^---\s+a?\/?/, "").trim(); continue; }
        if (/^\+/.test(ln)) adds++;
        else if (/^-/.test(ln)) dels++;
      }
      const body = document.createElement("div");
      body.className = "oc-tool-out oc-diff";
      lines.forEach((ln) => {
        const span = document.createElement("span");
        if (/^\+/.test(ln) && !/^\+\+\+/.test(ln)) span.className = "oc-add";
        else if (/^-/.test(ln) && !/^---/.test(ln)) span.className = "oc-del";
        else if (/^@@/.test(ln)) span.className = "oc-hunk";
        span.textContent = ln || " ";
        body.appendChild(span);
      });

      const wrap = document.createElement("div");
      wrap.className = "oc-perm-diff";
      const long = lines.length > OC_DIFF_INLINE_MAX;
      const toggle = document.createElement("button");
      toggle.type = "button";
      toggle.className = "oc-perm-diff-toggle";
      toggle.innerHTML =
        `<span class="oc-perm-caret"></span>` +
        `<span class="oc-perm-file">${esc(file || "changes")}</span>` +
        `<span class="oc-perm-stat">` +
          (adds ? `<b class="oc-stat-add">+${adds}</b>` : "") +
          (dels ? `<b class="oc-stat-del">\u2212${dels}</b>` : "") +
        `</span>` +
        `<span class="oc-perm-lines">${lines.length} line${lines.length === 1 ? "" : "s"}</span>`;
      wrap.appendChild(toggle);
      wrap.appendChild(body);

      const setOpen = (open) => {
        wrap.classList.toggle("oc-open", open);
        toggle.setAttribute("aria-expanded", String(open));
        body.hidden = !open;
      };
      setOpen(!long);
      toggle.addEventListener("click", () => setOpen(body.hidden));
      return wrap;
    }

    function ocPermCard(r) {
      const rid = r.id || r.requestID;
      const permType = r.permission || r.tool || "tool";
      const patterns = (r.patterns && r.patterns.length) ? r.patterns : [];
      const meta = r.metadata || {};
      const body = patterns.join("\n") || meta.title || "";
      const card = document.createElement("div");
      card.className = "oc-perm";
      card.dataset.permId = rid;
      card.innerHTML = `
        <div class="oc-perm-head">△ ${esc(permType)} permission</div>
        <div class="oc-perm-body">
          ${meta.description ? `<p class="oc-perm-desc">${esc(meta.description)}</p>` : ""}
        </div>`;
      const bodyBox = card.querySelector(".oc-perm-body");
      if (meta.diff) {
        bodyBox.appendChild(ocPermDiffBlock(meta.diff));
      } else if (body) {
        const pre = document.createElement("div");
        pre.className = "oc-tool-out oc-perm-cmd";
        pre.textContent = body;
        bodyBox.appendChild(pre);
      }
      const btns = document.createElement("div");
      btns.className = "oc-perm-btns";
      [["once", "y", "allow once", "oc-yes"], ["always", "a", "always this session", "oc-yes"], ["reject", "n", "reject", "oc-no"]].forEach(([resp, key, label, cls]) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "oc-perm-btn " + cls;
        b.innerHTML = `<b>${key})</b>${esc(label)}`;
        b.addEventListener("click", () => agentReply(rid, resp, b));
        btns.appendChild(b);
      });
      bodyBox.appendChild(btns);
      if (elOcScreen) elOcScreen.appendChild(card);
      ocPermQueueUpdate();
      ocScroll();
      ocRenderStatus();
      return card;
    }

    async function agentPollPermissions() {
      if (!agent.enabled || !agent.sessionID) return;
      try {
        const d = await fetchJSON("/api/agent/permission");
        const reqs = Array.isArray(d) ? d : (d.requests || []);
        // include subagent sessions — their permission requests belong to
        // this turn too and must be approvable from here
        reqs.forEach((r) => {
          const rid = r.id || r.requestID;
          if (!rid || document.querySelector(`.oc-perm[data-perm-id="${rid}"]`)) return;
          ocPermCard(r);
        });
      } catch (_) { /* agent server may be mid-restart */ }
    }

    // ── agent question cards (opencode question tool) ───────────────
    function ocQuestionCard(r) {
      const rid = r.id || r.requestID;
      if (!rid || document.querySelector(`.oc-question[data-qid="${rid}"]`)) return null;
      const questions = r.questions || [];
      if (!questions.length) return null;
      const card = document.createElement("div");
      card.className = "oc-perm oc-question";
      card.dataset.qid = rid;
      card.innerHTML = `<div class="oc-perm-head">? agent question</div>`;
      const box = document.createElement("div");
      box.className = "oc-perm-body";
      const answers = questions.map(() => []);
      const blocks = [];
      let sent = false;

      const allAnswered = () => answers.every((a) => a.length > 0);

      const submit = async () => {
        if (sent || !allAnswered()) return;
        sent = true;
        try {
          await postJSON("/api/agent/question/reply", { requestID: rid, answers });
          ocPermResolve(card, "answered");
          twEmit({ type: "tw.question.resolved", properties: { requestID: rid, note: "answered" } });
        } catch (err) {
          sent = false;
          const errEl = card.querySelector(".oc-q-err");
          if (errEl) errEl.textContent = "reply failed: " + err.message;
        }
      };

      questions.forEach((q, qi) => {
        const blk = document.createElement("div");
        blk.className = "oc-q-block";
        const head = questions.length > 1 ? `<div class="oc-q-head">${esc(q.header || "Question " + (qi + 1))}</div>` : "";
        blk.innerHTML = `${head}<p class="oc-q-text">${esc(q.question || "")}</p>`;
        const opts = q.options || [];
        opts.forEach((o) => {
          const b = document.createElement("button");
          b.type = "button";
          b.className = "oc-q-opt";
          b.innerHTML = `<b>${esc(o.label)}</b>${o.description ? `<span class="oc-q-desc">${esc(o.description)}</span>` : ""}`;
          b.addEventListener("click", () => {
            blk.querySelectorAll(".oc-q-opt.oc-sel").forEach((x) => x.classList.remove("oc-sel"));
            if (!q.multiple && answers[qi][0] === o.label) { answers[qi] = []; return; }
            if (q.multiple && answers[qi].includes(o.label)) {
              answers[qi] = answers[qi].filter((l) => l !== o.label);
              b.classList.remove("oc-sel");
            } else {
              answers[qi] = q.multiple ? answers[qi].concat([o.label]) : [o.label];
              b.classList.add("oc-sel");
            }
            if (!q.multiple && q.custom === false) submit();
          });
          blk.appendChild(b);
        });
        if (q.custom !== false) {
          const row = document.createElement("div");
          row.className = "oc-q-custom";
          const inp = document.createElement("input");
          inp.type = "text";
          inp.placeholder = "type your own answer…";
          inp.autocomplete = "off";
          const go = () => {
            const v = inp.value.trim();
            if (!v) return;
            blk.querySelectorAll(".oc-q-opt.oc-sel").forEach((x) => x.classList.remove("oc-sel"));
            answers[qi] = [v];
            submit();
          };
          inp.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); go(); } });
          const b = document.createElement("button");
          b.type = "button";
          b.className = "oc-q-send";
          b.textContent = "send";
          b.addEventListener("click", go);
          row.appendChild(inp);
          row.appendChild(b);
          blk.appendChild(row);
        }
        box.appendChild(blk);
        blocks.push(blk);
      });

      const btns = document.createElement("div");
      btns.className = "oc-perm-btns";
      const answerBtn = document.createElement("button");
      answerBtn.type = "button";
      answerBtn.className = "oc-perm-btn oc-yes";
      answerBtn.innerHTML = "<b>↵)</b>answer";
      answerBtn.addEventListener("click", submit);
      const skipBtn = document.createElement("button");
      skipBtn.type = "button";
      skipBtn.className = "oc-perm-btn oc-no";
      skipBtn.innerHTML = "<b>x)</b>skip question";
      skipBtn.addEventListener("click", async () => {
        if (sent) return;
        sent = true;
        try {
          await postJSON("/api/agent/question/reject", { requestID: rid });
          ocPermResolve(card, "skipped");
          twEmit({ type: "tw.question.resolved", properties: { requestID: rid, note: "skipped" } });
        } catch (err) {
          sent = false;
          const errEl = card.querySelector(".oc-q-err");
          if (errEl) errEl.textContent = "reject failed: " + err.message;
        }
      });
      btns.appendChild(answerBtn);
      btns.appendChild(skipBtn);
      box.appendChild(btns);
      const errEl = document.createElement("div");
      errEl.className = "oc-q-err";
      box.appendChild(errEl);
      card.appendChild(box);
      if (elOcScreen) elOcScreen.appendChild(card);
      ocPermQueueUpdate();
      ocScroll();
      ocRenderStatus();
      return card;
    }

    async function ocPollQuestions() {
      if (!agent.enabled || !agent.sessionID) return;
      try {
        const d = await fetchJSON("/api/agent/question");
        const reqs = Array.isArray(d) ? d : (d.requests || []);
        // only surface questions for the ACTIVE session — stale questions
        // from old sessions stay on the agent server, untouched
        reqs.forEach((r) => {
          if ((r.sessionID || "") !== agent.sessionID) return;
          ocQuestionCard(r);
        });
      } catch (_) { /* agent server may be mid-restart */ }
    }

    async function agentEnsureSession() {
      if (!agent.sessionID) {
        const d = await postJSON("/api/agent/session/new", {});
        const sid = d.id;
        if (!sid) throw new Error(d.error || "could not create agent session");
        agent.sessionID = sid;
        twSetSession(sid, "page");
      }
      // start permission polling while a session is active
      if (!agent.pollTimer) {
          agent.pollTimer = setInterval(() => {
            if (agent.busy) { agentPollPermissions(); ocPollQuestions(); }
          }, 2000);
        }
      return agent.sessionID;
    }

    // ── live event stream (SSE) from opencode ──────────────────────
    agent.es = null;
    agent.onEvent = null;

    function agentEvents() {
      if (agent.es) return agent.es;
      try {
        const es = new EventSource("/api/agent/events");
        es.onmessage = (ev) => {
          let d = null;
          try { d = JSON.parse(ev.data); } catch (_) { return; }
          if (agent.onEvent) agent.onEvent(d);
          else ocFollowEvent(d);
          twEmit(d);
        };
        es.onerror = () => { /* EventSource auto-reconnects */ };
        agent.es = es;
      } catch (_) { agent.es = null; }
      return agent.es;
    }

    // ── shared conversation (header panel, scripts/ai-panel.js) ─────
    // One current session for the AI page and the header panel, kept in
    // localStorage; the panel subscribes to the SSE stream above instead
    // of opening its own EventSource.
    const TW_SESSION_KEY = "tuxwall.agent.session";
    const twListeners = new Set();
    const twSessionSubs = new Set();
    const twModelSubs = new Set();
    let twExtBusy = false;

    function twStoredSession() {
      try { return localStorage.getItem(TW_SESSION_KEY) || null; } catch (_) { return null; }
    }
    function twSetSession(sid, from) {
      sid = sid || null;
      if (sid === twStoredSession()) return;
      try {
        if (sid) localStorage.setItem(TW_SESSION_KEY, sid);
        else localStorage.removeItem(TW_SESSION_KEY);
      } catch (_) { /* private mode: in-memory only */ }
      twSessionSubs.forEach((fn) => { try { fn(sid, from || "panel"); } catch (_) { } });
    }
    function twEmit(d) {
      twListeners.forEach((fn) => { try { fn(d); } catch (_) { } });
    }
    function twReleaseEvents() {
      if (twListeners.size || agent.onEvent || agent.busy || !agent.es) return;
      try { agent.es.close(); } catch (_) { }
      agent.es = null;
    }
    // first line "[TuxWall context: …]" + blank line, added by the panel
    function twParseContext(text) {
      const m = /^\[TuxWall context: ([^\]\n]*)\]\n\n?/.exec(String(text || ""));
      return m ? { context: m[1].trim(), text: String(text).slice(m[0].length) } : { context: "", text: String(text || "") };
    }
    // opencode V2 returns {type, content[]} newest first; V1 {info, parts}.
    // Normalise both to V1 shape, oldest first.
    function twNormalizeMessages(list) {
      const out = (Array.isArray(list) ? list : []).map((m) => {
        if (m && m.info) return m;
        if (!m || (m.type !== "user" && m.type !== "assistant")) return null;
        const info = { id: m.id, role: m.type, time: m.time || {}, tokens: m.tokens, cost: m.cost,
          modelID: (m.model && (m.model.id || m.model.modelID)) || "", error: m.error || null };
        if (m.type === "user") return { info, parts: [{ type: "text", text: m.text || "" }] };
        const parts = (m.content || []).map((c) => {
          if (!c || c.type !== "tool") return c;
          const st = Object.assign({}, c.state || {});
          if (Array.isArray(st.content) && st.output == null) {
            st.output = st.content.map((x) => (x && x.type === "text" ? x.text : typeof x === "string" ? x : "")).join("");
          }
          if (st.error && typeof st.error === "object") st.error = st.error.message || JSON.stringify(st.error);
          if (st.metadata && !st.meta) st.meta = st.metadata;
          return { type: "tool", id: c.id, tool: c.name, name: c.name, state: st };
        });
        return { info, parts };
      }).filter(Boolean);
      const t = (m) => (m.info.time && (m.info.time.created || m.info.time.start)) || 0;
      return out.map((m, i) => [m, i]).sort((a, b) => (t(a[0]) - t(b[0])) || (a[1] - b[1])).map((x) => x[0]);
    }
    async function twFetchMessages(sid) {
      const res = await fetch("/api/agent/session/messages?id=" + encodeURIComponent(sid), { cache: "no-store" });
      if (res.status === 401) handleSessionExpired();
      let d = {};
      try { d = await res.json(); } catch (_) { }
      if (!res.ok || !d.ok) {
        const err = new Error(d.error || ("HTTP " + res.status));
        err.notFound = d.status === 404 || /not ?found/i.test(d.error || "");
        throw err;
      }
      return twNormalizeMessages(d.messages);
    }
    function twSetModel(id, from) {
      if (elAgentModel && id != null && [...elAgentModel.options].some((o) => o.value === id)) {
        elAgentModel.value = id;
        agent.model = id;
        try { localStorage.setItem("tuxwall.agent.model", id); } catch (_) { }
        ocRenderStatus();
      }
      twModelSubs.forEach((fn) => { try { fn(elAgentModel ? elAgentModel.value : id, from || "panel"); } catch (_) { } });
    }
    // remote turn (started from the panel) shown on the AI page
    function ocFollowEvent(d) {
      if (!d || agent.busy || !agent.booted) return;
      const props = d.properties || {};
      const onPage = state.activeView === "ai";
      if (d.type === "permission.asked") {
        const rid = props.id || props.requestID;
        if (onPage && twExtBusy && rid && !document.querySelector(`.oc-perm[data-perm-id="${rid}"]`)) ocPermCard(props);
        return;
      }
      if (d.type === "question.asked" || d.type === "question.v2.asked") {
        if (onPage && (props.sessionID || "") === agent.sessionID) ocQuestionCard(props);
        return;
      }
      if (!agent.sessionID || props.sessionID !== agent.sessionID) return;
      if (d.type === "session.idle") {
        if (!agent.remote && !twExtBusy) return;
        agent.remote = false;
        if (onPage) { agent.stale = false; ocLoadSession(agent.sessionID); ocSetState("idle"); }
        else agent.stale = true;
      } else if (d.type === "message.part.delta" || d.type === "message.part.updated") {
        agent.remote = true;
        if (onPage && elOcState && elOcState.textContent !== "busy") ocSetState("busy");
      }
    }
    function ocLocalEvent(d) {
      const p = (d && d.properties) || {};
      if (d.type === "tw.permission.resolved") {
        const c = document.querySelector(`.oc-perm[data-perm-id="${p.requestID}"]`);
        if (c) ocPermResolve(c, p.note || "answered");
      } else if (d.type === "tw.question.resolved") {
        const c = document.querySelector(`.oc-question[data-qid="${p.requestID}"]`);
        if (c) ocPermResolve(c, p.note || "answered");
      }
    }
    // bring the AI page in line with the shared session
    function twSyncPage() {
      if (!agent.booted || agent.busy) return;
      const sid = twStoredSession();
      if (sid === agent.sessionID && !agent.stale) return;
      agent.stale = false;
      ocToolEls.clear(); ocToolGroups.clear();
      if (sid) {
        ocLoadSession(sid).then(() => {
          if (twExtBusy) { agentPollPermissions(); ocPollQuestions(); }
        });
      } else {
        ocBootScreen(false);
      }
    }
    twSessionSubs.add((sid, from) => {
      if (from === "page") return;
      if (state.activeView === "ai") twSyncPage();
      else agent.stale = true;
    });

    window.twAgent = {
      session: twStoredSession,
      setSession: (sid) => twSetSession(sid, "panel"),
      async ensureSession() {
        const sid = twStoredSession();
        if (sid) return sid;
        agent.sessionID = null;
        return agentEnsureSession();
      },
      newSession() {
        if (agent.busy) return false;
        twSetSession(null, "panel");
        return true;
      },
      onSession(fn) { twSessionSubs.add(fn); return () => twSessionSubs.delete(fn); },
      subscribe(fn) {
        twListeners.add(fn);
        agentEvents();
        return () => { twListeners.delete(fn); twReleaseEvents(); };
      },
      // resolves once the shared stream is connected (or after `ms`)
      ready(ms) {
        const es = agentEvents();
        if (!es || es.readyState === 1) return Promise.resolve(!!es);
        return new Promise((resolve) => {
          const done = (ok) => { clearTimeout(t); es.removeEventListener("open", onOpen); resolve(ok); };
          const onOpen = () => done(true);
          const t = setTimeout(() => done(false), ms || 4000);
          es.addEventListener("open", onOpen);
        });
      },
      emitLocal(d) { ocLocalEvent(d); twEmit(d); },
      messages: twFetchMessages,
      normalizeMessages: twNormalizeMessages,
      parseContext: twParseContext,
      async loadModels(force) { await agentLoadModels(!!force); return elAgentModel; },
      modelInfo: () => agent.modelInfo || null,
      openModels: (opts) => agentOpenModels(opts),
      model: () => (elAgentModel ? elAgentModel.value : ""),
      setModel: (id) => twSetModel(id, "panel"),
      onModel(fn) { twModelSubs.add(fn); return () => twModelSubs.delete(fn); },
      isAdmin: () => isAdminUser(),
      pageBusy: () => agent.busy,
      setExternalBusy(on) { twExtBusy = !!on; if (!on) twReleaseEvents(); },
      get: fetchJSON,
      post: postJSON,
    };

    // ── agent prompt pipeline (terminal) ────────────────────────────
    function ocClearInput() {
      if (elOcInput) { elOcInput.value = ""; elOcInput.style.height = "auto"; }
      ocUpdateModeNote("");
      ocPopupHide();
    }

    function ocUpdateModeNote(val) {
      const v = (val != null ? val : (elOcInput ? elOcInput.value : "")).trim();
      if (!elOcNote || !elOcMark) return;
      if (v.startsWith("/")) { elOcNote.textContent = "command"; elOcNote.className = "oc-mode-note"; elOcMark.textContent = "/"; }
      else if (v.startsWith("!")) { elOcNote.textContent = "shell"; elOcNote.className = "oc-mode-note oc-shell"; elOcMark.textContent = "!"; }
      else { elOcNote.textContent = "build"; elOcNote.className = "oc-mode-note"; elOcMark.textContent = "❯"; }
    }

    async function ocShell(command) {
      if (!command) return;
      if (agent.busy) { ocLine("a task is already running — press esc to abort", "oc-muted"); return; }
      ocLine(command, "oc-echo");
      try {
        const sid = await agentEnsureSession();
        agent.busy = true;
        ocSetState("busy");
        const d = await postJSON("/api/agent/shell", { sessionID: sid, command });
        const res = d.result || {};
        const parts = res.parts || [];
        let out = "";
        parts.forEach((p) => {
          const t = p.type || "";
          if (t === "tool" || t.startsWith("tool")) {
            const st = p.state || {};
            if (st.output != null && typeof st.output !== "object") out += st.output;
            if (st.error) out += (out ? "\n" : "") + st.error;
          } else if (t === "text" && p.text) {
            out += (out ? "\n" : "") + p.text;
          }
        });
        if (String(out).trim()) ocBlock(out);
        else ocLine("(no output)", "oc-muted");
      } catch (err) {
        ocLine("shell error: " + err.message, "oc-error");
        ocSetState("error");
      } finally {
        agent.busy = false;
        if (!document.querySelector(".oc-perm:not(.oc-approved):not(.oc-denied)")) ocSetState("idle");
        ocRenderStatus();
      }
    }

    async function ocAbort() {
      if (!agent.sessionID) { ocLine("no active session", "oc-muted"); return; }
      if (!agent.busy) { ocLine("nothing running", "oc-muted"); return; }
      // detach the live event handlers immediately so the UI stops waiting
      agent.onEvent = null;
      try {
        await postJSON("/api/agent/session/abort", { sessionID: agent.sessionID });
        ocLine("aborted", "oc-warn");
      } catch (err) {
        ocLine("abort failed: " + err.message, "oc-error");
      }
      // force-finish the pending turn locally even if the server is slow
      // to confirm: clear any open permission cards and reset the state
      document.querySelectorAll(".oc-perm:not(.oc-approved):not(.oc-denied)").forEach((el) => {
        if (el.classList.contains("oc-question") && el.dataset.qid) {
          postJSON("/api/agent/question/reject", { requestID: el.dataset.qid }).catch(() => {});
        }
        ocPermResolve(el, "cancelled");
      });
      agent.busy = false;
      ocSetState("idle");
      agentUpdateStats();
    }

    async function ocRunCommand(raw) {
      const trimmed = raw.trim();
      const sp = trimmed.indexOf(" ");
      const cmd = (sp === -1 ? trimmed : trimmed.slice(0, sp)).toLowerCase();
      ocLine(trimmed, "oc-echo");
      const model = elAgentModel ? elAgentModel.value : "";
      const need = () => agent.sessionID || agentEnsureSession();
      try {
        switch (cmd) {
          case "/help":
            ocHelpModal();
            break;
          case "/new":
          case "/clear":
            ocToolEls.clear(); ocToolGroups.clear();
            ocBootScreen(false);
            ocLine("new session — type a prompt to begin", "oc-info");
            break;
          case "/sessions":
          case "/resume":
          case "/continue":
            ocSessionsModal();
            break;
          case "/undo": {
            const d = await postJSON("/api/agent/session/revert", { sessionID: await need() });
            ocLine("undid last message — file changes reverted (git)", "oc-ok");
            break;
          }
          case "/redo": {
            await postJSON("/api/agent/session/unrevert", { sessionID: await need() });
            ocLine("redone", "oc-ok");
            break;
          }
          case "/compact":
          case "/summarize": {
            ocLine("compacting session context…", "oc-info");
            await postJSON("/api/agent/session/summarize", { sessionID: await need(), model });
            ocLine("session compacted", "oc-ok");
            break;
          }
          case "/share": {
            const d = await postJSON("/api/agent/session/share", { sessionID: await need() });
            const s = d.session || {};
            const url = s.share || (s.share && s.share.url) || "";
            ocLine("shared: " + (url || "(no url returned — is sharing configured?)"), "oc-ok");
            break;
          }
          case "/unshare": {
            await postJSON("/api/agent/session/unshare", { sessionID: await need() });
            ocLine("session unshared", "oc-ok");
            break;
          }
          case "/init": {
            ocLine("analyzing project, writing AGENTS.md…", "oc-info");
            await postJSON("/api/agent/session/init", { sessionID: await need(), model });
            ocLine("AGENTS.md created", "oc-ok");
            break;
          }
          case "/abort":
            await ocAbort();
            break;
          case "/models":
            if (window.twModels) {
              agentOpenModels({ tab: "default" });
              ocLine("models & providers opened — the side-panel picker switches this conversation", "oc-info");
            } else if (elAgentModel) {
              elAgentModel.focus();
              ocLine("model picker focused in the side panel — it applies to the next message", "oc-info");
            }
            break;
          case "/exit":
          case "/quit":
          case "/q":
            ocLine("opencode is the only assistant — nothing to exit to", "oc-muted");
            break;
          default:
            ocLine("unknown command: " + cmd + " — try /help", "oc-error");
        }
      } catch (err) {
        ocLine("error: " + err.message, "oc-error");
      }
    }

    // ── modals (sessions, help) ─────────────────────────────────────
    function ocModalOpen(title, bodyEl) {
      if (!elOcOverlay || !elOcModal) return;
      elOcModal.innerHTML = "";
      const head = document.createElement("div");
      head.className = "oc-modal-head";
      head.innerHTML = `<span>${esc(title)}</span><button class="oc-modal-x" type="button">✕</button>`;
      head.querySelector(".oc-modal-x").addEventListener("click", ocModalClose);
      const body = document.createElement("div");
      body.className = "oc-modal-body";
      if (bodyEl) body.appendChild(bodyEl);
      elOcModal.appendChild(head);
      elOcModal.appendChild(body);
      elOcOverlay.hidden = false;
    }

    function ocModalClose() { if (elOcOverlay) elOcOverlay.hidden = true; }

    function ocHelpModal() {
      const wrap = document.createElement("div");
      wrap.style.padding = "6px 4px";
      const head = document.createElement("div");
      head.className = "oc-help-cmd";
      head.innerHTML = `<b>command</b><span>what it does</span>`;
      head.style.opacity = "0.5";
      wrap.appendChild(head);
      OC_COMMANDS.forEach((c) => {
        const row = document.createElement("div");
        row.className = "oc-help-cmd";
        row.innerHTML = `<b>${esc(c.cmd)}${c.alias ? ` <i style="color:var(--oc-muted)">${esc(c.alias)}</i>` : ""}</b><span>${esc(c.desc)}</span>`;
        wrap.appendChild(row);
      });
      const extra = document.createElement("div");
      extra.className = "oc-help-cmd";
      extra.style.marginTop = "10px";
      extra.innerHTML = `<b>@file</b><span>fuzzy-search files and attach to the prompt</span>`;
      wrap.appendChild(extra);
      const extra2 = document.createElement("div");
      extra2.className = "oc-help-cmd";
      extra2.innerHTML = `<b>!command</b><span>run a shell command on the gateway</span>`;
      wrap.appendChild(extra2);
      ocModalOpen("opencode — help", wrap);
    }

    async function ocSessionsModal() {
      const wrap = document.createElement("div");
      wrap.innerHTML = `<div class="oc-modal-empty">loading sessions…</div>`;
      ocModalOpen("sessions — click to continue one", wrap);
      try {
        const d = await fetchJSON("/api/agent/session");
        const sessions = Array.isArray(d) ? d : (d.sessions || []);
        wrap.innerHTML = "";
        if (!sessions.length) {
          wrap.innerHTML = `<div class="oc-modal-empty">no sessions yet — send a prompt first</div>`;
          return;
        }
        sessions.sort((a, b) => {
          const at = (a.time && (a.time.updated || a.time.created)) || 0;
          const bt = (b.time && (b.time.updated || b.time.created)) || 0;
          return bt - at;
        });
        sessions.forEach((s) => {
          const row = document.createElement("div");
          row.className = "oc-sess" + (s.id === agent.sessionID ? " oc-sel" : "");
          const raw = (s.time && (s.time.updated || s.time.created)) || null;
          let when = "";
          if (raw) {
            const ms = typeof raw === "number" && String(raw).length === 10 ? raw * 1000 : raw;
            when = new Date(typeof ms === "number" ? ms : Date.parse(ms)).toLocaleString();
          }
          const title = s.title || s.id;
          row.innerHTML = `
            <span class="oc-sess-title">${s.id === agent.sessionID ? "<b>● </b>" : ""}${esc(String(title).slice(0, 70))}</span>
            <span class="oc-sess-time">${esc(when)}</span>`;
          const del = document.createElement("button");
          del.type = "button";
          del.className = "oc-sess-act";
          del.textContent = "delete";
          del.addEventListener("click", async (e) => {
            e.stopPropagation();
            if (!(await window.twConfirm("Delete this agent session?"))) return;
            try {
              await postJSON("/api/agent/session/delete", { sessionID: s.id });
              row.remove();
              if (s.id === agent.sessionID) agent.sessionID = null;
              if (s.id === twStoredSession()) twSetSession(null, "page");
            } catch (err) { ocLine("delete failed: " + err.message, "oc-error"); }
          });
          row.appendChild(del);
          row.addEventListener("click", () => { ocModalClose(); ocLoadSession(s.id); });
          wrap.appendChild(row);
        });
      } catch (err) {
        wrap.innerHTML = `<div class="oc-modal-empty">${esc(err.message || "failed to load sessions")}</div>`;
      }
    }

    async function ocLoadSession(sid) {
      ocToolEls.clear(); ocToolGroups.clear();
      if (elOcScreen) elOcScreen.innerHTML = "";
      agent.sessionID = sid;
      twSetSession(sid, "page");
      try {
        const msgs = await twFetchMessages(sid);
        if (agent.sessionID !== sid) return;
        if (elOcScreen) elOcScreen.innerHTML = "";
        ocToolEls.clear(); ocToolGroups.clear();
        if (!msgs.length) { ocLine("(empty session)", "oc-muted"); return; }
        msgs.forEach((m) => ocRenderHistoryMsg(m.info, m.parts));
        ocLine("— session restored · " + msgs.length + " messages —", "oc-muted");
        ocScroll();
      } catch (err) {
        if (err.notFound && agent.sessionID === sid) {
          ocToolEls.clear(); ocToolGroups.clear();
          ocBootScreen(false);
          return;
        }
        ocLine("failed to load session: " + err.message, "oc-error");
      }
    }

    function ocRenderHistoryMsg(info, parts) {
      const role = info && info.role;
      if (role === "user") {
        const text = (parts || []).filter((p) => p.type === "text").map((p) => p.text).join("\n");
        if (text) ocUserMsg(text);
        return;
      }
      if (role !== "assistant") return;
      const modelLabel = (info && (info.modelID || (info.model && info.model.modelID))) || "";
      const el = ocAgentMsg(modelLabel);
      const body = el.querySelector(".oc-msg-body");
      let anchor = el;
      (parts || []).forEach((p) => {
        const t = p.type || "";
        if (t === "text" && p.text) {
          body.appendChild(document.createTextNode(p.text));
        } else if (t === "reasoning") {
          const rtext = (p.state && p.state.text) || p.text || "";
          if (rtext) {
            const th = document.createElement("div");
            th.className = "oc-thinking";
            th.textContent = rtext;
            body.appendChild(th);
          }
        } else if (t === "tool" || t.startsWith("tool")) {
          const entry = ocToolRow(p, null, el);
          anchor = entry.wrap;
        }
      });
      const tok = (info && info.tokens) || {};
      const totalTok = (tok.input || 0) + (tok.output || 0) + (tok.reasoning || 0);
      const tokEl = el.querySelector(".oc-msg-tok-v");
      if (tokEl && totalTok) tokEl.textContent = totalTok.toLocaleString() + " tokens";
      if (!body.childNodes.length && anchor === el) el.remove();
      const er = info && info.error;
      if (er) ocLine("Agent error: " + (er.message || (er.data && er.data.message) || er.name || "failed"), "oc-error");
      ocScroll();
    }

    // ── autocomplete popup (/ commands · @ files) ────────────────────
    let ocPopupItems = [];
    let ocPopupSel = 0;
    let ocPopupKind = null; // "cmd" | "file"
    let ocPopupToken = "";

    function ocPopupShow(kind, items, token) {
      if (!elOcPopup || !items.length) { ocPopupHide(); return; }
      ocPopupItems = items;
      ocPopupKind = kind;
      ocPopupToken = token || "";
      ocPopupSel = 0;
      ocPopupRender();
      elOcPopup.hidden = false;
    }

    function ocPopupRender() {
      if (!elOcPopup) return;
      elOcPopup.innerHTML = "";
      ocPopupItems.forEach((it, i) => {
        const row = document.createElement("div");
        row.className = "oc-popup-item" + (i === ocPopupSel ? " oc-sel" : "");
        if (ocPopupKind === "cmd") {
          row.innerHTML = `<span class="oc-pop-cmd">${esc(it.cmd)}</span><span class="oc-pop-desc">${esc(it.desc)}</span>` +
            (it.alias ? `<span class="oc-pop-hint">${esc(it.alias)}</span>` : "");
        } else {
          row.innerHTML = `<span class="oc-pop-desc" style="color:var(--oc-text)">${esc(it)}</span>`;
        }
        row.addEventListener("mousedown", (e) => { e.preventDefault(); ocPopupPick(i); });
        elOcPopup.appendChild(row);
      });
    }

    function ocPopupHide() {
      if (!elOcPopup) return;
      elOcPopup.hidden = true;
      ocPopupItems = [];
      ocPopupKind = null;
      ocPopupToken = "";
    }

    function ocPopupPick(i) {
      const it = ocPopupItems[i != null ? i : ocPopupSel];
      if (!it || !elOcInput) { ocPopupHide(); return; }
      const val = elOcInput.value;
      if (ocPopupKind === "cmd") {
        elOcInput.value = it.cmd + " ";
      } else {
        // replace the @token with @path
        const atIdx = val.lastIndexOf("@");
        if (atIdx >= 0) elOcInput.value = val.slice(0, atIdx) + "@" + it + " " + val.slice(atIdx + 1 + ocPopupToken.length);
      }
      ocPopupHide();
      elOcInput.focus();
      ocUpdateModeNote();
    }

    async function ocMaybePopup() {
      if (!elOcInput) return;
      const val = elOcInput.value;
      if (val.startsWith("/")) {
        const word = val.split(" ")[0].toLowerCase();
        const matches = OC_COMMANDS.filter((c) => c.cmd.startsWith(word));
        ocPopupShow("cmd", matches, word);
        return;
      }
      const atIdx = val.lastIndexOf("@");
      if (atIdx >= 0) {
        const after = val.slice(atIdx + 1);
        if (!after.includes(" ") && after.length <= 60) {
          if (!after) { ocPopupShow("file", [], ""); return; }
          try {
            const d = await fetchJSON("/api/agent/find/file?q=" + encodeURIComponent(after));
            if (d && d.ok !== false) ocPopupShow("file", d.files || [], after);
          } catch (_) { ocPopupHide(); }
          return;
        }
      }
      ocPopupHide();
    }

    // ── submit ──────────────────────────────────────────────────────
    function ocSubmit() {
      if (!elOcInput) return;
      const text = elOcInput.value.trim();
      if (!text) return;
      if (!elOcPopup.hidden) {
        if (ocPopupKind === "cmd" && OC_COMMANDS.some((c) => c.cmd === text)) {
          ocPopupHide(); // exact match — run it right away
        } else {
          ocPopupPick();
          return;
        }
      }
      ocClearInput();
      sendAgentMessage(text);
    }

    async function sendAgentMessage(text) {
      text = (text || "").trim();
      if (!text) return;
      if (text.startsWith("/")) return ocRunCommand(text);
      if (text.startsWith("!")) return ocShell(text.slice(1).trim());
      if (agent.busy) { ocLine("a task is already running — press esc to abort", "oc-muted"); return; }
      if (twExtBusy) { ocLine("the header assistant panel is still running a task — wait or stop it there", "oc-muted"); return; }

      ocUserMsg(text);
      agent.busy = true;
      ocSetState("busy");
      const model = elAgentModel ? elAgentModel.value : "";

      let msgEl = null, bodyEl = null, cursorEl = null, fullText = "", lastInfo = null;
      let watchdog = null;
      let assistantMsgID = null;
      let sid = null;

      const ensureMsg = () => {
        if (msgEl) return;
        msgEl = ocAgentMsg(model);
        bodyEl = msgEl.querySelector(".oc-msg-body");
        cursorEl = document.createElement("span");
        cursorEl.className = "oc-cursor";
        bodyEl.appendChild(cursorEl);
      };
      const setText = (t) => {
        ensureMsg();
        fullText = t || "";
        while (bodyEl.firstChild && bodyEl.firstChild !== cursorEl) bodyEl.removeChild(bodyEl.firstChild);
        bodyEl.insertBefore(document.createTextNode(fullText), cursorEl);
        ocScroll();
      };
      const finish = (err) => {
        agent.onEvent = null;
        clearTimeout(watchdog);
        if (cursorEl) cursorEl.remove();
        if (err) {
          if (msgEl && !fullText) msgEl.remove();
          ocLine(String(err), "oc-error");
          ocSetState("error");
        } else {
          if (msgEl && lastInfo) {
            const tok = lastInfo.tokens || {};
            const total = (tok.input || 0) + (tok.output || 0) + (tok.reasoning || 0);
            const tokEl = msgEl.querySelector(".oc-msg-tok-v");
            if (tokEl && total) tokEl.textContent = total.toLocaleString() + " tokens";
          }
          if (!msgEl && ocToolEls.size === 0) ocLine("(agent finished)", "oc-muted");
          ocSetState("idle");
          agent.msgs += 1;
          // authoritative usage: opencode tracks cumulative session totals
          if (sid) {
            fetchJSON("/api/agent/session?id=" + encodeURIComponent(sid)).then((s) => {
              const t = s.tokens || {};
              agent.tokens = (t.input || 0) + (t.output || 0) + (t.reasoning || 0)
                + (t.cache && (t.cache.read || 0) || 0) + (t.cache && (t.cache.write || 0) || 0);
              agent.cost = s.cost || 0;
              agentUpdateStats();
            }).catch(() => {
              // fallback: accumulate from the last event we saw
              const tok = (lastInfo && lastInfo.tokens) || {};
              agent.tokens += (tok.input || 0) + (tok.output || 0) + (tok.reasoning || 0);
              agent.cost += (lastInfo && lastInfo.cost) || 0;
              agentUpdateStats();
            });
          } else {
            const tok = (lastInfo && lastInfo.tokens) || {};
            agent.tokens += (tok.input || 0) + (tok.output || 0) + (tok.reasoning || 0);
            agent.cost += (lastInfo && lastInfo.cost) || 0;
            agentUpdateStats();
          }
        }
        agent.busy = false;
        agentUpdateStats();
      };

      bumpWatchdog();
      function bumpWatchdog() {
        clearTimeout(watchdog);
        watchdog = setTimeout(async () => {
          if (!agent.busy) return;
          // a pending permission request means the agent is waiting on the
          // user, not stuck — keep waiting as long as approvals are pending
          // (any session: subagent requests count too)
          try {
            // recover any permission card lost to an SSE gap: re-render
            // pending requests that have no card in the terminal yet
            await agentPollPermissions();
            const d = await fetchJSON("/api/agent/permission");
            const pending = (Array.isArray(d) ? d : (d.requests || []))
              .filter((r) => !document.querySelector(`.oc-perm[data-perm-id="${r.id}"].oc-denied, .oc-perm[data-perm-id="${r.id}"].oc-approved`));
            if (pending.length) { bumpWatchdog(); return; }
          } catch (_) { /* proceed to timeout */ }
          // an unanswered question card also means the agent is waiting
          // on the user, not stuck — keep waiting while it is on screen
          try {
            await ocPollQuestions();
            if (document.querySelector(".oc-question:not(.oc-approved):not(.oc-denied)")) { bumpWatchdog(); return; }
          } catch (_) { /* proceed to timeout */ }
          finish("Timed out waiting for agent events (is tuxwall-agent.service healthy?). Check: journalctl -u tuxwall.service -t -n 50 | grep agent");
        }, 180000);
      }

      try {
        sid = await agentEnsureSession();
        agentEvents();
        agent.onEvent = (ev) => {
          if (!agent.busy) return; // aborted — ignore stale events
          const props = ev.properties || {};
          const type = ev.type;
          if (type === "permission.asked") {
            // permission requests always render, even from subagent
            // sessions (they carry their own sessionID) — filtering on
            // sessionID here made prompts invisible and hung the turn
            bumpWatchdog();
            const r = props;
            const rid = r.id || r.requestID;
            if (rid && !document.querySelector(`.oc-perm[data-perm-id="${rid}"]`)) ocPermCard(r);
            return;
          }
          if (type === "question.asked" || type === "question.v2.asked") {
            bumpWatchdog();
            ocQuestionCard(props);
            return;
          }
          if (type === "question.replied" || type === "question.v2.replied") {
            const qc = document.querySelector(`.oc-question[data-qid="${props.requestID}"]`);
            if (qc) ocPermResolve(qc, "answered");
            return;
          }
          if (type === "question.rejected" || type === "question.v2.rejected") {
            const qc = document.querySelector(`.oc-question[data-qid="${props.requestID}"]`);
            if (qc) ocPermResolve(qc, "skipped");
            return;
          }
          if (props.sessionID !== sid) return;
          if (type === "message.updated") {
            const info = props.info || {};
            if (info.role === "assistant") { lastInfo = info; assistantMsgID = info.id; }
            if (info.error) finish("Agent error: " + (info.error.message || JSON.stringify(info.error)));
          } else if (type === "message.part.updated") {
            const part = props.part || {};
            if (part.messageID && assistantMsgID && part.messageID !== assistantMsgID) return;
            const pt = part.type || "";
            if (pt === "text") {
              bumpWatchdog();
              setText(part.text || "");
            } else if (pt === "reasoning") {
              bumpWatchdog();
            } else if (pt === "tool" || pt.startsWith("tool")) {
              bumpWatchdog();
              // Make the assistant message early so the collapsed tool
              // summary has a stable anchor even when the model emits tools
              // before its first text delta.
              ensureMsg();
              ocToolRow(part, null, msgEl);
            }
          } else if (type === "message.part.delta") {
            if (props.messageID && assistantMsgID && props.messageID !== assistantMsgID) return;
            bumpWatchdog();
            if (props.field === "text" && props.delta) setText(fullText + props.delta);
          } else if (type === "session.idle") {
            finish();
          }
        };

        const d = await postJSON("/api/agent/message", { sessionID: sid, text, model });
        if (!d.async) {
          // server fell back to blocking mode: response is the final message
          agent.onEvent = null;
          clearTimeout(watchdog);
          if (msgEl) msgEl.remove();
          const parts = d.parts || [];
          const el = ocAgentMsg(model);
          const body = el.querySelector(".oc-msg-body");
          let anchor = el;
          parts.forEach((p) => {
            const pt = p.type || "";
            if (pt === "text" && p.text) body.appendChild(document.createTextNode(p.text));
            else if (pt === "tool" || pt.startsWith("tool")) anchor = ocToolRow(p, null, el).wrap;
          });
          const tok = d.tokens || {};
          const total = (tok.input || 0) + (tok.output || 0) + (tok.reasoning || 0);
          const tokEl = el.querySelector(".oc-msg-tok-v");
          if (tokEl && total) tokEl.textContent = total.toLocaleString() + " tokens";
          agent.tokens += total;
          agent.cost += d.cost || 0;
          agent.msgs += 1;
          agent.busy = false;
          ocSetState("idle");
          agentUpdateStats();
        }
      } catch (err) {
        finish(err.message + (err.detail ? "\n" + err.detail : ""));
      }
    }

    // ── terminal event bindings ─────────────────────────────────────
    if (elAgentNewSess) {
      elAgentNewSess.addEventListener("click", () => {
        ocToolEls.clear(); ocToolGroups.clear();
        ocBootScreen(false);
        ocLine("new session — type a prompt to begin", "oc-info");
        if (elOcInput) elOcInput.focus();
      });
    }
    if (elAgentSessBtn) elAgentSessBtn.addEventListener("click", () => ocSessionsModal());
    const elAgentModelsBtn = document.getElementById("agent-models-btn");
    if (elAgentModelsBtn) elAgentModelsBtn.addEventListener("click", () => agentOpenModels());
    if (elOcSend) elOcSend.addEventListener("click", ocSubmit);
    if (elOcOverlay) elOcOverlay.addEventListener("click", (e) => { if (e.target === elOcOverlay) ocModalClose(); });
    if (elAgentModel) {
      elAgentModel.addEventListener("change", () => {
        if (elAgentModel.value === AGENT_CONNECT_OPT) {
          elAgentModel.value = agent.model || "";
          agentOpenModels({ tab: "connect" });
          return;
        }
        agent.model = elAgentModel.value;
        try { localStorage.setItem("tuxwall.agent.model", elAgentModel.value); } catch (_) {}
        ocLine("model → " + (elAgentModel.value || "default"), "oc-muted");
        ocRenderStatus();
        twModelSubs.forEach((fn) => { try { fn(elAgentModel.value, "page"); } catch (_) { } });
      });
    }
    if (elOcInput) {
      elOcInput.addEventListener("keydown", (e) => {
        if (!elOcPopup || !elOcPopup.hidden) {
          if (e.key === "ArrowDown") { e.preventDefault(); ocPopupSel = Math.min(ocPopupSel + 1, ocPopupItems.length - 1); ocPopupRender(); return; }
          if (e.key === "ArrowUp") { e.preventDefault(); ocPopupSel = Math.max(ocPopupSel - 1, 0); ocPopupRender(); return; }
          if (e.key === "Tab") { e.preventDefault(); ocPopupPick(); return; }
          if (e.key === "Escape") { e.preventDefault(); ocPopupHide(); return; }
        }
        if (e.key === "Enter" && !e.shiftKey) {
          e.preventDefault();
          ocSubmit();
          return;
        }
        if (e.key === "Escape") {
          e.preventDefault();
          if (!elOcOverlay || elOcOverlay.hidden) {
            if (agent.busy) ocAbort();
          } else {
            ocModalClose();
          }
          return;
        }
        if (e.key === "c" && e.ctrlKey) { e.preventDefault(); ocPopupHide(); return; }
      });
      elOcInput.addEventListener("input", () => {
        elOcInput.style.height = "auto";
        elOcInput.style.height = Math.min(elOcInput.scrollHeight, 180) + "px";
        ocUpdateModeNote();
        ocMaybePopup();
      });
    }

    // opencode is the only AI assistant — expose enable hook for switchView()
    window.__tuxwallAgentEnable = agentSetEnabled;
  })();

  function init() {
    els.search.addEventListener("input", (e) => {
      state.filter = e.target.value;
      render();
    });

    els.secSuricataTabs.addEventListener("click", (e) => {
      const btn = e.target.closest(".seg-btn");
      if (!btn || !btn.dataset.sev) return;
      if (btn.dataset.sev === state.suricataSev) return;
      state.suricataSev = btn.dataset.sev;
      els.secSuricataTabs.querySelectorAll(".seg-btn").forEach((b) =>
        b.classList.toggle("active", b.dataset.sev === state.suricataSev));
      refreshSuricata();
    });

    els.refresh.addEventListener("click", () => {
      refresh();
      refreshDns();
      refreshDomains();
      refreshFirewall();
      refreshSecurity();
      refreshSuricata();
      refreshZeek();
      refreshZeekQuic();
      refreshAide();
      refreshDeceptionIfVisible();
      refreshCrowdsec();
      refreshCustomBlocklist();
      refreshBandwidth();
      refreshBlocklists();
      refreshSystem();
      refreshWireguard();
      refreshOverview();
    });

    els.auto.addEventListener("change", (e) => {
      if (e.target.checked) schedule();
      else if (state.timer) clearInterval(state.timer);
    });

    document.querySelectorAll("th.sortable").forEach((th) => {
      th.addEventListener("click", () => {
        const key = th.dataset.sort;
        if (state.sortKey === key) {
          state.sortDir *= -1;
        } else {
          state.sortKey = key;
          state.sortDir = 1;
        }
        render();
      });
    });

    els.body.addEventListener("click", async (e) => {
      const fb = e.target.closest(".forget-btn");
      if (fb) {
        if (!(await window.twConfirm(`Forget ${fb.dataset.name}?\n\nDevice monitoring removes this offline device with its traffic and address history. If it connects again, it shows up as a new device.`))) return;
        fb.disabled = true;
        try {
          await postJSON(`/api/devices/${encodeURIComponent(fb.dataset.devId)}/forget`, {});
          await refresh();
        } catch (err) {
          showBanner(true, "Forget device: " + err.message);
          fb.disabled = false;
        }
        return;
      }
      const btn = e.target.closest(".ban-btn, .unban-btn");
      if (!btn) return;
      const banning = btn.classList.contains("ban-btn");
      const label = btn.dataset.hostname || btn.dataset.ip;
      if (!(await window.twConfirm(banning
          ? `Ban ${label}? This blocks all internet access (firewall + DNS).`
          : `Unban ${label}?`))) return;
      btn.disabled = true;
      try {
        await postJSON(banning ? "/api/leases/ban" : "/api/leases/unban", {
          ip: btn.dataset.ip,
          hostname: btn.dataset.hostname,
          mac: btn.dataset.mac,
        });
        await refresh();
      } catch (err) {
        showBanner(true, (banning ? "Ban: " : "Unban: ") + err.message);
        btn.disabled = false;
      }
    });

    const ovIssueList = document.getElementById("ov-health-issues");
    if (ovIssueList) {
      const openIssue = (li) => {
        if (!li || !li.dataset.view) return;
        switchView(li.dataset.view);
        if (history.replaceState) history.replaceState(null, "", "#" + li.dataset.view);
      };
      ovIssueList.addEventListener("click", (e) => openIssue(e.target.closest(".ov-issue")));
      ovIssueList.addEventListener("keydown", (e) => {
        if (e.key !== "Enter" && e.key !== " ") return;
        const li = e.target.closest(".ov-issue");
        if (!li || !li.dataset.view) return;
        e.preventDefault();
        openIssue(li);
      });
    }

    document.querySelectorAll(".ov-post-link").forEach((link) => {
      link.addEventListener("click", (e) => {
        e.preventDefault();
        switchView(link.dataset.view);
        if (history.replaceState) history.replaceState(null, "", "#" + link.dataset.view);
      });
    });

    document.querySelectorAll(".nav-item").forEach((item) => {
      item.addEventListener("click", (e) => {
        e.preventDefault();
        switchView(item.dataset.view);
        if (history.replaceState) history.replaceState(null, "", "#" + item.dataset.view);
      });
    });

    window.addEventListener("resize", () => {
      if (state.activeView === "bandwidth" && state.bwData) {
        renderBandwidth(state.bwData);
      }
      if (state.activeView === "overview") {
        if (state.ovData) renderOverview(state.ovData);
        if (ovMap) ovMap.map.invalidateSize();
      }
      if (state.activeView === "security" && secMap) {
        secMap.map.invalidateSize();
      }
    });

    let initial = (location.hash || "").replace("#", "");
    // System > Traffic Shaping moved to Bandwidth (3.4.1); the old VLANs page is
    // Interfaces > Networks (3.4.2, redesign); enhance.js opens the sub-tab
    if (initial === "system/shaping") initial = "bandwidth";
    if (/^vlans(\/|$)/.test(initial)) initial = "interfaces";
    let storedView = "";
    try { storedView = localStorage.getItem("tuxwall.view") || ""; } catch (_) { }
    if (!initial) initial = storedView || "overview";
    const viewKnown = (name) => !!name && (VIEW_TITLES[name] || name.startsWith("plugin:"));
    const settingsPane = /^settings\/([a-z]+)$/.exec(initial);
    const securityPane = /^security\/([a-z]+)$/.exec(initial);
    const clientsPane = initial === "system/dhcp" ? [initial, "pools"] : /^clients\/([a-z]+)$/.exec(initial);
    if (settingsPane) openSettingsPane(settingsPane[1]);
    else if (securityPane) openSecurityPane(securityPane[1]);
    else if (clientsPane) openClientsPane(clientsPane[1]);
    else switchView(viewKnown(initial) ? initial : (viewKnown(storedView) ? storedView : "overview"));

    bindBlocklistActions();
    bindRpzActions();
    bindBlocklistCatalog();
    bindDomainActions();
    bindHostEdit();
    bindConfigEdit();
    bindSqm();
    bindUpdates();
    bindLogs();
    bindSystemBackups();
    bindWireguardActions();
    bindFirewallActions();
    bindSecurityBans();
    bindAideActions();
    bindCanaryActions();
    bindHoneypotActions();
    bindCustomBlocklist();
    bindCsBanModal();
    bindCommunityBans();
    bindSettings();

    let cachedTheme = null;
    try {
      cachedTheme = JSON.parse(localStorage.getItem(THEME_STORAGE_KEY) || "null");
    } catch (err) {
      cachedTheme = null;
    }
    if (cachedTheme && cachedTheme.theme && cachedTheme.theme.colors) {
      state.allThemes = [Object.assign({ builtin: false }, cachedTheme.theme)];
      applyTheme(cachedTheme.id, { persist: false, repaint: false });
      state.themeBootstrapped = true;
    }

    bindAuthActions();
    bindTotpActions();
    bindUsersActions();
    observeSizeRecovery();
    bootstrapAuth();

    // Online / Offline status indicator (2026-11-09 audit: was
    // navigator.onLine - the BROWSER's connection, always true on LAN
    // even when the router itself is unreachable. Now reports whether
    // the router's API actually answers.)
    const brandStatusText = document.getElementById("brand-status-text");
    const brandStatusDot  = document.getElementById("brand-status-dot");
    let routerReachable = null;
    window._tuxwallSetReachable = (ok) => {
      if (routerReachable === ok) return;
      routerReachable = ok;
      if (brandStatusText) brandStatusText.textContent = ok ? "Online" : "Router unreachable";
      if (brandStatusDot)  brandStatusDot.dataset.status = ok ? "online" : "offline";
    };
    function updateNetStatus() {
      // probe the router directly: a 5s timeout on the session endpoint
      fetch("/api/auth/session", { signal: AbortSignal.timeout ? AbortSignal.timeout(5000) : undefined })
        .then(() => window._tuxwallSetReachable(true))
        .catch(() => window._tuxwallSetReachable(false));
    }
    updateNetStatus();
    window.addEventListener("online",  updateNetStatus);
    window.addEventListener("offline", updateNetStatus);

    // Sidebar version badge (shown on login-independent init too)
    const brandVersion = document.getElementById("brand-version");
    if (brandVersion && !brandVersion.textContent) {
      fetchJSON("/api/system")
        .then((d) => {
          if (d && d.tuxwall_version) setBrandVersion(brandVersion, d.tuxwall_version);
        })
        .catch(() => {});
    }
  }

  function setLoginError(msg) {
    els.loginError.hidden = !msg;
    els.loginError.textContent = msg || "";
  }

  function showLoginGate(setupMode, errmsg) {
    state.loginSetupMode = !!setupMode;
    els.loginHeading.textContent = setupMode ? "Welcome to TuxWall" : "TuxWall";
    els.loginSub.textContent = setupMode
      ? "Create the administrator account to secure this dashboard."
      : "Enter your credentials to manage this network";
    els.loginBtn.textContent = setupMode ? "Create & sign in" : "Sign in";
    els.loginTotpLabel.hidden = true;
    els.loginTotp.hidden = true;
    els.loginTotp.value = "";
    setLoginError(errmsg || "");
    document.body.classList.add("locked");
    els.loginGate.hidden = false;
    setTimeout(() => {
      try { (setupMode ? els.loginUser : els.loginPass).focus(); } catch (err) { }
    }, 60);
  }

  function hideLoginGate() {
    els.loginGate.hidden = true;
    document.body.classList.remove("locked");
    // Two frames: one for the browser to apply the class removal, one for it
    // to lay the dashboard out. Measuring any earlier just reads zeros again.
    requestAnimationFrame(() => requestAnimationFrame(remeasureLayout));
  }

  function applyDefaultPasswordWarning(flag) {
    if (!flag) return;
    els.usersMsg.textContent = "You are signed in with the default password (admin / tuxwall) - change it with the Change password button.";
  }

  function roleLabel() {
    if (state.isOwner) return "primary admin";
    return state.role === "admin" ? "admin" : "read-only";
  }

  function applyRoleUI() {
    const isAdmin = state.role === "admin";
    // The AI Assistant reaches the opencode agent, which runs shell commands
    // and holds sudo, so it is admin-only server-side. Hide it for viewers
    // rather than leaving a panel that only returns 403.
    // Service logs (/api/logs/**) are admin-only server-side too.
    document.querySelectorAll('.nav-item[data-view="settings"], .nav-item[data-view="ai"], .nav-item[data-view="logs"], #ai-panel-btn')
      .forEach((el) => { el.hidden = !isAdmin; });
    document.dispatchEvent(new CustomEvent("tw:role", { detail: { admin: isAdmin } }));
    if (alertsVisible()) showAlertSettings();
    const ddnsTab = document.querySelector('#dns-subtabs [data-dns-pane="ddns"]');
    if (ddnsTab) ddnsTab.hidden = !isAdmin;
    if (!isAdmin && ddnsTab && ddnsTab.classList.contains("active")) setDnsTab("stats");
    const pluginTab = document.querySelector('#sys-subtabs [data-sys-pane="plugins"]');
    if (pluginTab) pluginTab.hidden = !isAdmin;
    if (!isAdmin && pluginTab && pluginTab.classList.contains("active")) setSysTab("status");
    els.usersCard.hidden = false;
    updateTotpCard();
    els.usersAdmin.hidden = !state.canManageUsers;
    els.userMenuName.textContent = state.username || "";
    els.userMenuRole.textContent = roleLabel();
    if (els.userMenu) els.userMenu.hidden = false;
    if (els.userMenuBtn) {
      els.userMenuBtn.setAttribute("aria-label", "Account menu for " + (state.username || "user"));
    }
    startIncidentPolling();
    if (isAdmin) loadPluginHost(); else clearPluginHost();
    refreshAvatarUI();
    if (!isAdmin && (state.activeView === "settings" || state.activeView === "ai" || state.activeView === "logs" ||
                     (state.activeView || "").startsWith("plugin:"))) {
      switchView("overview");
    }
    if (state.data) render();
    if (state.svcData) renderServices();
  }

  async function loadUsers() {
    if (!state.canManageUsers) return;
    try {
      const d = await fetchJSON("/api/auth/users");
      state.users = d.users || [];
      renderUsers();
      els.usersMsg.textContent = "";
    } catch (err) {
      els.usersMsg.textContent = err.message;
    }
  }

  const SVG_OPEN = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">`;
  const ICONS = {
    edit: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 20h9"/><path d="M16.5 3.5a2.12 2.12 0 0 1 3 3L9 17l-4 1 1-4Z"/></svg>`,
    power: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 2v10"/><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/></svg>`,
    delete: `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 15H6L5 6"/><path d="M10 10v7M14 10v7"/></svg>`,
    ban: `${SVG_OPEN}<circle cx="12" cy="12" r="9"/><path d="M5.64 5.64 18.36 18.36"/></svg>`,
    active: `${SVG_OPEN}<circle cx="12" cy="12" r="9"/><path d="m7.5 12 3 3 6-6"/></svg>`,
    enable: `${SVG_OPEN}<path d="M12 2v10"/><path d="M18.36 6.64a9 9 0 1 1-12.73 0"/></svg>`,
    disable: `${SVG_OPEN}<circle cx="12" cy="12" r="9"/><path d="m6 6 12 12"/></svg>`,
    config: `${SVG_OPEN}<path d="M12 2.5 14 3l.8 2.2 2 1.1 2.3-.5 1.5 2.6-1.5 1.8v2.3l1.5 1.8-1.5 2.6-2.3-.5-2 1.1L14 20l-2 .5-2-.5-.8-2.2-2-1.1-2.3.5-1.5-2.6 1.5-1.8v-2.3L3.4 8.7l1.5-2.6 2.3.5 2-1.1L10 3Z" transform="translate(0 0.75)"/><circle cx="12" cy="12" r="3"/></svg>`,
    import: `${SVG_OPEN}<path d="M13 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V10l-7-7Z"/><path d="M13 3v7h7"/><path d="M2 15h11m-4-4 4 4-4 4"/></svg>`,
    backup: `${SVG_OPEN}<ellipse cx="12" cy="6" rx="7" ry="3"/><path d="M5 6v7c0 1.7 3.1 3 7 3h1"/><path d="M19 6v5"/><path d="M5 10c0 1.7 3.1 3 7 3"/><path d="M16 17h6m-3-3-3 3 3 3"/></svg>`,
    updates: `${SVG_OPEN}<path d="M20 11a8 8 0 0 0-14-5L4 8"/><path d="M4 3v5h5"/><path d="M4 13a8 8 0 0 0 14 5l2-2"/><path d="M20 21v-5h-5"/><path d="M12 7v5l3 2"/></svg>`,
    exposed: `${SVG_OPEN}<path d="M12 3 3.5 7v5c0 5 3.5 8 8.5 9 5-1 8.5-4 8.5-9V7L12 3Z"/><path d="M12 8v5"/><circle cx="12" cy="17" r=".8" fill="currentColor" stroke="none"/></svg>`,
    lock: `${SVG_OPEN}<rect x="4.5" y="10.5" width="15" height="11" rx="2.2"/><path d="M7.5 10.5V7a4.5 4.5 0 0 1 9 0v3.5"/><circle cx="12" cy="15.1" r="1"/><path d="M12 16.1v2"/></svg>`,
    download: `${SVG_OPEN}<path d="M12 3v12"/><path d="m7 10 5 5 5-5"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>`,
    export: `${SVG_OPEN}<path d="M13 4h6a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2H6a2 2 0 0 1-2-2v-5"/><path d="M10 14 20 4"/><path d="M14 4h6v6"/></svg>`,
    browse: `${SVG_OPEN}<rect x="1.5" y="1.5" width="21" height="21" rx="3"/><path d="M4.5 9V7a2 2 0 0 1 2-2h3l2 2h6a2 2 0 0 1 2 2v1"/><path d="M4.5 10.5h15v2.5M4.5 10.5v6a2 2 0 0 0 2 2h5"/><circle cx="15.2" cy="15.1" r="3.1"/><path d="m17.5 17.4 2.4 2.4"/></svg>`,
    verify: `${SVG_OPEN}<path d="M12 3 5 6v6c0 4 3 7 7 9 4-2 7-5 7-9V6z"/><path d="m9 12 2.1 2.1L15.4 10"/></svg>`,
    pin: `${SVG_OPEN}<path d="M9 4h6l-1 5 3 3v2H7v-2l3-3z"/><path d="M12 14v6"/></svg>`,
    up: `${SVG_OPEN}<path d="M12 19V5"/><path d="m5 12 7-7 7 7"/></svg>`,
    down: `${SVG_OPEN}<path d="M12 5v14"/><path d="m5 12 7 7 7-7"/></svg>`,
  };
  ICONS.trash = ICONS.delete;
  ICONS.unban = ICONS.active;

  function actBtn(kind, title, attrs, extra) {
    const k = kind === "trash" ? "delete" : kind;
    const cls = "act-btn act-" + k + (extra ? " " + extra : "");
    return `<button class="${cls}" type="button" title="${esc(title)}" aria-label="${esc(title)}" ${attrs || ""}>${ICONS[k]}</button>`;
  }

  function iconBtn(icon, title, attrs) {
    const k = icon === "trash" ? "delete" : icon;
    return actBtn(k, title, attrs, k === "delete" ? "act-danger" : "");
  }

  function setBtnIcon(btn, kind, label, on) {
    btn.classList.add("btn-act");
    btn.innerHTML = `${ICONS[kind] || ""}<span>${esc(label)}</span>`;
    btn.dataset.on = on ? "1" : "0";
  }

  function renderUsers() {
    const me = state.username;
    const q = (els.usersSearch.value || "").trim().toLowerCase();
    const users = (state.users || []).filter((u) =>
      !q || u.username.toLowerCase().includes(q) || (u.fullname || "").toLowerCase().includes(q)
    );
    els.usersCount.textContent = `${users.length} of ${(state.users || []).length} users`;
    els.usersTbody.innerHTML = users.map((u) => {
      const badge = u.owner
        ? `<span class="badge badge-static">Primary admin</span>`
        : u.role === "admin"
          ? `<span class="badge badge-ok">Admin</span>`
          : `<span class="badge">Viewer</span>`;
      // Everyone being "Enabled" was visual noise that made the one account
      // that *is* disabled no easier to spot. A quiet dot for the normal case
      // lets the exception carry the weight instead.
      const status = `<span class="u-state"><span class="status-dot" data-status="${u.disabled ? "inactive" : "active"}"></span>` +
        `${u.disabled ? "Disabled" : "Enabled"}</span>`;
      // /api/auth/users already returns these two; neither was ever shown.
      const twofa = u.totp
        ? `<span class="u-2fa on" title="Two-factor authentication is enabled">ON</span>`
        : `<span class="u-2fa off" title="Password only - no second factor">OFF</span>`;
      const created = u.created
        ? `<span class="u-created" title="${esc(new Date(u.created * 1000).toLocaleString())}">${esc(formatRelative(u.created))}</span>`
        : `<span class="muted">—</span>`;
      const actions = u.owner
        ? (
          iconBtn("edit", "Edit", `data-edit="${esc(u.username)}"`) +
          iconBtn(u.disabled ? "enable" : "disable", u.disabled ? "Enable" : "Disable", `data-toggle="${esc(u.username)}" data-enabled="${u.disabled ? "0" : "1"}"`)
        )
        : (
          iconBtn("edit", "Edit", `data-edit="${esc(u.username)}"`) +
          iconBtn(u.disabled ? "enable" : "disable", u.disabled ? "Enable" : "Disable", `data-toggle="${esc(u.username)}" data-enabled="${u.disabled ? "0" : "1"}"`) +
          iconBtn("trash", "Remove", `data-del="${esc(u.username)}"`)
        );
      return `
        <tr class="${u.disabled ? "u-row-off" : ""}">
          <td><b>${esc(u.username)}</b>${u.username === me ? ` <span class="u-you">you</span>` : ""}</td>
          <td>${u.fullname ? esc(u.fullname) : '<span class="muted">—</span>'}</td>
          <td>${badge}</td>
          <td>${status}</td>
          <td>${twofa}</td>
          <td>${created}</td>
          <td class="wg-actions td-right">${actions}</td>
        </tr>`;
    }).join("");
  }

  function closeUserModal() {
    els.userModal.hidden = true;
    els.umMsg.textContent = "";
  }

  function openUserModal(user) {
    els.umMsg.textContent = "";
    els.umSave.disabled = false;
    els.umName.readOnly = !!user;
    els.umName.value = user ? user.username : "";
    els.umFullname.value = user ? (user.fullname || "") : "";
    els.umCurrent.value = "";
    els.umPass.value = "";
    els.umPass2.value = "";
    const isSelf = !!(user && user.username === state.username);
    const canEditProfile = !user || state.canManageUsers;
    els.umCurrentField.hidden = !isSelf;
    els.umPassField.hidden = false;
    els.umPass2Field.hidden = false;
    els.umPassLabel.textContent = user ? "New password (blank = keep current)" : "Password (min 8)";
    els.umPass.placeholder = user ? "leave blank to keep current" : "min 8 characters";
    els.umFullname.parentElement.hidden = !canEditProfile;
    els.umRoleField.hidden = isSelf || !!(user && user.owner);
    els.umEnabledField.hidden = isSelf || !!(user && user.owner);
    if (user) {
      els.umRole.value = user.role || "viewer";
      els.umEnabled.checked = !user.disabled;
    } else {
      els.umRole.value = "viewer";
      els.umEnabled.checked = true;
    }
    els.userModalTitle.textContent = isSelf
      ? "Change your password"
      : user ? `Edit user — ${user.username}` : "Add user";
    els.userModal.hidden = false;
    setTimeout(() => {
      try { (isSelf ? els.umCurrent : (user ? els.umFullname : els.umName)).focus(); } catch (err) { }
    }, 60);
  }

  function bindUsersActions() {
    els.nuOpen.addEventListener("click", () => openUserModal(null));
    els.userModalClose.addEventListener("click", closeUserModal);
    els.umCancel.addEventListener("click", closeUserModal);
    els.userModal.addEventListener("click", (e) => {
      if (e.target === els.userModal) closeUserModal();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && !els.userModal.hidden) closeUserModal();
    });
    els.usersSearch.addEventListener("input", renderUsers);

    els.umSave.addEventListener("click", async () => {
      const editing = els.umName.readOnly;
      const isSelf = els.umCurrentField.hidden === false;
      const username = els.umName.value.trim();
      const fullname = els.umFullname.value.trim();
      const current = els.umCurrent.value;
      const password = els.umPass.value;
      els.umMsg.textContent = "";
      if (!username) {
        els.umMsg.textContent = "Enter a username.";
        return;
      }
      if (!editing && !password) {
        els.umMsg.textContent = "Enter a password (min 8 characters).";
        return;
      }
      if (password && password !== els.umPass2.value) {
        els.umMsg.textContent = "Passwords do not match.";
        return;
      }
      if (isSelf && password && !current) {
        els.umMsg.textContent = "Enter your current password.";
        return;
      }
      if (isSelf && !password) {
        els.umMsg.textContent = "Enter a new password.";
        return;
      }
      els.umSave.disabled = true;
      try {
        if (isSelf) {
          if (!els.umFullname.parentElement.hidden) {
            await postJSON("/api/auth/users/update", { username, fullname });
          }
          await postJSON("/api/auth/password", { current, new: password });
          els.usersMsg.textContent = "Your password has been updated.";
        } else if (editing) {
          const body = { username, fullname };
          if (password) body.password = password;
          if (!els.umRoleField.hidden) body.role = els.umRole.value;
          if (!els.umEnabledField.hidden) body.enabled = els.umEnabled.checked;
          await postJSON("/api/auth/users/update", body);
          els.usersMsg.textContent = `Updated ${username}.`;
        } else {
          await postJSON("/api/auth/users/add", {
            username, password, fullname,
            role: els.umRole.value,
            enabled: els.umEnabled.checked,
          });
          els.usersMsg.textContent = `Added ${username}.`;
        }
        closeUserModal();
        await loadUsers();
      } catch (err) {
        els.umMsg.textContent = err.message;
      } finally {
        els.umSave.disabled = false;
      }
    });

    els.usersTbody.addEventListener("click", async (e) => {
      const del = e.target.closest("[data-del]");
      const tog = e.target.closest("[data-toggle]");
      const edt = e.target.closest("[data-edit]");
      if (!del && !tog && !edt) return;
      try {
        if (del) {
          const username = del.dataset.del;
          if (!(await window.twConfirm(`Remove user "${username}"? Their session ends immediately.`))) return;
          await postJSON("/api/auth/users/delete", { username });
          els.usersMsg.textContent = `Removed ${username}.`;
          await loadUsers();
        } else if (tog) {
          const username = tog.dataset.toggle;
          const enabled = tog.dataset.enabled === "1";
          if (enabled) {
            const self = username === state.username;
            const msg = self
              ? `Disable user "${username}"? This is YOUR account - your session ends immediately and you must sign in as another admin.`
              : `Disable user "${username}"? Their session ends immediately.`;
            if (!(await window.twConfirm(msg))) return;
          }
          await postJSON("/api/auth/users/enabled", { username, enabled: !enabled });
          els.usersMsg.textContent = `${username} ${enabled ? "disabled" : "enabled"}.`;
          await loadUsers();
        } else if (edt) {
          const user = (state.users || []).find((u) => u.username === edt.dataset.edit);
          if (user) openUserModal(user);
        }
      } catch (err) {
        els.usersMsg.textContent = err.message;
      }
    });
  }

  function handleSessionExpired() {
    if (!state.authed) return;
    state.authed = false;
    state.role = "viewer";
    state.isOwner = false;
    state.canManageUsers = false;
    els.logoutBtn.hidden = true;
    if (els.userMenu) els.userMenu.hidden = true;
    if (els.userMenuPop) els.userMenuPop.hidden = true;
    if (els.userMenuBtn) els.userMenuBtn.setAttribute("aria-expanded", "false");
    stopIncidentPolling();
    els.userMenuName.textContent = "";
    els.userMenuRole.textContent = "";
    els.loginPass.value = "";
    showLoginGate(false, "Session expired. Sign in again.");
    updateTotpCard();
  }

  const INCIDENT_SEV_LABEL = { critical: "Critical", warning: "Warning", info: "Info" };

  // "silenced for 1 hour (until 14:05)" / "silenced until resolved"
  function silencedText(sv) {
    if (!sv) return "";
    if (sv.until == null) return "silenced until resolved";
    const t = new Date(sv.until * 1000);
    const sameDay = new Date().toDateString() === t.toDateString();
    return "silenced until " + (sameDay ? t.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : formatDateTime(sv.until));
  }

  function isAdminUser() {
    return state.role === "admin" || state.isOwner;
  }

  function setIncidentPanel(open) {
    if (!els.incidentPanel || !els.incidentBell) return;
    els.incidentPanel.hidden = !open;
    els.incidentBell.setAttribute("aria-expanded", open ? "true" : "false");
  }

  function incidentItemHtml(inc) {
    const sev = (inc.severity || "info").toLowerCase();
    const resolved = inc.status !== "active";
    let ackBtn = "";
    if (isAdminUser()) {
      if (resolved) {
        ackBtn = `<button class="incident-ack incident-dismiss" type="button" data-id="${esc(inc.id)}" data-dismiss="1" title="Dismiss from history" aria-label="Dismiss incident from history">&times;</button>`;
      } else if (!inc.acknowledged) {
        ackBtn = `<button class="incident-ack incident-dismiss" type="button" data-id="${esc(inc.id)}" title="Confirm incident" aria-label="Confirm incident">&times;</button>`;
      }
    }
    const meta = resolved
      ? `Resolved ${formatRelative(inc.resolved_at || inc.last_seen)}`
      : `${INCIDENT_SEV_LABEL[sev] || "Info"} · ${formatRelative(inc.last_seen)}${inc.acknowledged ? " · acknowledged" : ""}${inc.silenced ? " · " + silencedText(inc.silenced) : ""}`;
    // service health incidents carry short steps (same look as the device "What to do")
    const steps = !resolved && Array.isArray(inc.steps) && inc.steps.length
      ? `<div class="dev-guide incident-item-guide"><p class="dev-guide-h"><b>What to do</b></p><ol>${inc.steps.map((x) => `<li>${esc(x)}</li>`).join("")}</ol></div>`
      : "";
    return `<div class="incident-item${resolved ? " is-resolved" : ""}${!resolved && inc.silenced ? " is-silenced" : ""}" data-sev="${esc(sev)}" data-id="${esc(inc.id)}">
      <span class="incident-dot" aria-hidden="true"></span>
      <div class="incident-item-copy">
        <div class="incident-item-title">${esc(inc.title || "Incident")}</div>
        <div class="incident-item-detail">${esc(inc.detail || "")}</div>
        ${steps}
        <div class="incident-item-meta">${esc(meta)}</div>
      </div>
      ${ackBtn}
    </div>`;
  }

  function renderIncidents(d) {
    state.incidents = d;
    const items = d.incidents || [];
    const active = items.filter((i) => i.status === "active");
    const resolved = items.filter((i) => i.status !== "active").slice(0, 12);
    const unack = d.unacknowledged || 0;
    // 3.4.3: silenced alerts stay listed (greyed) but leave the badge
    const attention = typeof d.attention === "number" ? d.attention : unack;

    if (els.incidentBadge) {
      els.incidentBadge.textContent = attention > 99 ? "99+" : String(attention);
      els.incidentBadge.hidden = attention === 0;
    }
    if (els.incidentSummary) {
      els.incidentSummary.textContent = active.length
        ? `${active.length} active${d.critical ? ` · ${d.critical} critical` : ""}`
        : "All clear";
    }
    if (els.incidentAckAll) {
      els.incidentAckAll.hidden = !isAdminUser() || unack === 0;
    }
    if (els.incidentUpdated) {
      els.incidentUpdated.textContent = "Updated " + new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
    }

    if (!els.incidentList) return;
    if (!active.length && !resolved.length) {
      els.incidentList.innerHTML = '<div class="incident-empty"><b>All clear</b><br>No active incidents or recent history.</div>';
      return;
    }
    let html = "";
    html += active.length
      ? active.map(incidentItemHtml).join("")
      : '<div class="incident-empty">No active incidents.</div>';
    if (resolved.length) {
      html += '<div class="incident-history-label">Recent history</div>';
      html += resolved.map(incidentItemHtml).join("");
    }
    els.incidentList.innerHTML = html;
    if (window.twAskButton) {
      const byId = new Map(items.map((i) => [String(i.id), i]));
      els.incidentList.querySelectorAll(".incident-item").forEach((el) => {
        const inc = byId.get(el.dataset.id);
        const meta = el.querySelector(".incident-item-meta");
        const b = inc && meta && window.twAskButton({
          title: "Ask AI about incident: " + (inc.title || "Incident"),
          text: incidentAskText(inc),
          context: "Incidents › " + (inc.title || "Incident"),
          onAsk: () => setIncidentPanel(false),
        });
        if (b) meta.appendChild(b);
      });
    }
  }

  function incidentAskText(inc) {
    const when = (t) => (t ? new Date(t * 1000).toLocaleString() : "—");
    const sev = (inc.severity || "info").toLowerCase();
    const l = ["Explain this TuxWall incident: what caused it, is it still a problem, and what should I do?", "",
      "Incident: " + (inc.title || "Incident")];
    if (inc.detail) l.push("Detail: " + inc.detail);
    if (Array.isArray(inc.steps) && inc.steps.length) l.push("Suggested steps: " + inc.steps.join(" / "));
    l.push("Severity: " + (INCIDENT_SEV_LABEL[sev] || sev) + " · status: " + (inc.status === "active" ? "active" : "resolved") +
      (inc.acknowledged ? " (acknowledged)" : ""));
    l.push("First seen: " + when(inc.first_seen) + " · last seen: " + when(inc.last_seen) +
      (inc.resolved_at ? " · resolved: " + when(inc.resolved_at) : ""));
    if (inc.key) l.push("Source check: " + inc.key);
    return l.join("\n");
  }

  async function refreshIncidents() {
    if (!state.authed) return;
    try {
      const d = await fetchJSON("/api/incidents?limit=120");
      renderIncidents(d);
      if (alertsVisible()) refreshAlertsPage();
    } catch (err) {
      /* Keep the last timeline visible if the poll fails. */
    }
  }

  function startIncidentPolling() {
    if (!state.authed) return;
    if (els.incidentWrap) els.incidentWrap.hidden = false;
    if (state.incidentTimer) clearInterval(state.incidentTimer);
    refreshIncidents();
    state.incidentTimer = setInterval(refreshIncidents, 20000);
  }

  function stopIncidentPolling() {
    if (state.incidentTimer) {
      clearInterval(state.incidentTimer);
      state.incidentTimer = null;
    }
    if (els.incidentWrap) els.incidentWrap.hidden = true;
    setIncidentPanel(false);
    state.incidents = null;
  }

  function bindIncidents() {
    if (!els.incidentBell || !els.incidentPanel) return;
    els.incidentBell.addEventListener("click", (e) => {
      e.stopPropagation();
      const open = els.incidentPanel.hidden;
      setIncidentPanel(open);
      if (open) refreshIncidents();
    });
    document.addEventListener("click", (e) => {
      if (els.incidentWrap && !els.incidentWrap.contains(e.target)) setIncidentPanel(false);
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") setIncidentPanel(false);
    });
    if (els.incidentAckAll) {
      els.incidentAckAll.addEventListener("click", async () => {
        try {
          await postJSON("/api/incidents/ack-all", {});
          await refreshIncidents();
        } catch (err) {
          if (els.incidentSummary) els.incidentSummary.textContent = err.message;
        }
      });
    }
    if (els.incidentList) {
      els.incidentList.addEventListener("click", async (e) => {
        const btn = e.target.closest(".incident-ack");
        if (!btn) return;
        btn.disabled = true;
        try {
          const endpoint = btn.dataset.dismiss ? "/api/incidents/dismiss" : "/api/incidents/ack";
          await postJSON(endpoint, { id: btn.dataset.id });
          await refreshIncidents();
        } catch (err) {
          btn.disabled = false;
          if (els.incidentSummary) els.incidentSummary.textContent = err.message;
        }
      });
    }
    if (els.incidentSettings) {
      // the bell's "view all": System > Alerts, at the history (its "Alert settings" button scrolls to the settings)
      els.incidentSettings.addEventListener("click", () => {
        setIncidentPanel(false);
        openAlertsPage("history");
      });
    }
    bindAlertsPage();
    bindAlertTypes();
  }

  // ---- System > Alerts: the incident history with filters (3.4.2) -------------
  const alertsPage = { offset: 0, limit: 50, total: 0, items: [], open: new Set(), busy: false, timer: 0 };
  const ALERT_PUSH_CLASS = { sent: "absorb", partial: "counted", failed: "block", rate_limited: "counted", dashboard_only: "log" };
  const ALERT_STATUS_LABEL = { open: "Open", resolved: "Resolved", notice: "Push only" };

  function alertsEl(id) { return document.getElementById(id); }

  // System > Alerts, scrolled to a section: "history" (the list) or
  // "settings" (notifications, device alerts, alert types; 3.4.3: the former
  // Settings > Alerts). opts.replace: no new history entry (old deep links).
  function openAlertsPage(section, opts) {
    const target = section === "settings" ? "sys-alerts-settings-section" : section === "history" ? "sys-alerts-card" : "";
    const scroll = () => {
      const el = target && alertsEl(target);
      if (el) el.scrollIntoView({ block: "start", behavior: "smooth" });
    };
    // the history above the settings may still be loading: scroll again once it is drawn
    alertsPage.scrollTo = section === "settings" ? scroll : null;
    if (alertsVisible()) { scroll(); return; }
    if (window.twGo) window.twGo("system", "alerts", { push: !(opts && opts.replace) }).then(() => setTimeout(scroll, 60));
    else { switchView("system"); setSysTab("alerts"); setTimeout(scroll, 60); }
  }

  window.twAlerts = { open: openAlertsPage };

  // the settings cards of System > Alerts: admins only (the channel URLs carry tokens)
  function showAlertSettings() {
    const admin = isAdminUser();
    const card = alertsEl("sys-alerts-notify-card");
    if (card) card.hidden = !admin;
    if (admin) loadAlertConfig();
    document.dispatchEvent(new CustomEvent("tw:alerts-pane", { detail: { admin } }));
  }

  function alertsQuery() {
    const q = new URLSearchParams();
    const v = (id) => (alertsEl(id) || {}).value || "";
    if (v("sys-alerts-status") && v("sys-alerts-status") !== "all") q.set("status", v("sys-alerts-status"));
    if (v("sys-alerts-sev")) q.set("severity", v("sys-alerts-sev"));
    if (v("sys-alerts-src")) q.set("source", v("sys-alerts-src"));
    if (v("sys-alerts-q").trim()) q.set("q", v("sys-alerts-q").trim());
    return q;
  }

  function alertDuration(sec) {
    if (sec === null || sec === undefined) return "—";
    return sec < 60 ? "< 1m" : formatDuration(sec);
  }

  function alertPushCell(r) {
    const one = (p, what) => p
      ? `<span class="trip-result" data-action="${esc(ALERT_PUSH_CLASS[p.result] || "")}" title="${esc(what + ": " + (p.label || p.result) + (p.channels && p.channels.length ? " (" + p.channels.join(", ") + ")" : ""))}">${esc(p.label || p.result)}</span>`
      : "";
    const a = one((r.push || {}).opened, r.kind === "notification" ? "Push" : "When it opened");
    const b = one((r.push || {}).resolved, "When it resolved");
    if (!a && !b) return `<span class="muted" title="No push record (older than the push log, or not sent through it)">—</span>`;
    return a + (b ? `<span class="trip-tag trip-tag-quiet" title="When it resolved">resolved: ${esc(r.push.resolved.label || r.push.resolved.result)}</span>` : "");
  }

  function alertDetails(r) {
    const kv = [];
    const add = (k, v) => { if (v !== undefined && v !== null && v !== "") kv.push(`<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`); };
    add("Status", (ALERT_STATUS_LABEL[r.status] || r.status) + (r.acknowledged ? " · acknowledged" + (r.acknowledged_by ? " by " + r.acknowledged_by : "") : ""));
    add("Severity", INCIDENT_SEV_LABEL[r.severity] || r.severity);
    add("Source", r.source_label);
    add(r.kind === "notification" ? "Sent" : "Opened", formatDateTime(r.opened_at));
    if (r.resolved_at) add("Resolved", formatDateTime(r.resolved_at));
    if (r.kind !== "notification") add("Duration", alertDuration(r.duration) + (r.status === "open" ? " (still open)" : ""));
    if (r.occurrences > 1) add("Times in history", String(r.occurrences));
    if (r.acknowledged_at) add("Acknowledged", formatDateTime(r.acknowledged_at));
    const p = r.push || {};
    if (p.opened) add(r.kind === "notification" ? "Push" : "Push when opened", (p.opened.label || p.opened.result) + (p.opened.failed && p.opened.failed.length ? " (failed: " + p.opened.failed.join(", ") + ")" : p.opened.channels && p.opened.channels.length ? " (" + p.opened.channels.join(", ") + ")" : ""));
    if (p.resolved) add("Push when resolved", (p.resolved.label || p.resolved.result) + (p.resolved.failed && p.resolved.failed.length ? " (failed: " + p.resolved.failed.join(", ") + ")" : ""));
    if (r.push_only && r.kind !== "notification") add("Shown in the bell", "no - sent as a push only (the dashboard is unreachable while it lasts)");
    if (r.silenced) add("Silenced", silencedText(r.silenced).replace(/^silenced /, "") + (r.silenced.by ? " · by " + r.silenced.by : ""));
    if (r.alert_type) add("Alert type", r.alert_type.title + " · " + (ATYPE_MODE_LABEL[r.alert_type.mode] || r.alert_type.mode));
    add("Check", r.key);
    const steps = (r.steps || []).length
      ? `<div class="dev-guide incident-item-guide"><p class="dev-guide-h"><b>What to do</b></p><ol>${r.steps.map((x) => `<li>${esc(x)}</li>`).join("")}</ol></div>`
      : "";
    let acts = "";
    if (isAdminUser() && r.kind === "incident") {
      if (r.status === "open" && !r.acknowledged) acts = `<button type="button" class="btn btn-sm" data-alert-ack="${esc(r.id)}">Acknowledge</button>`;
      else if (r.status === "resolved") acts = `<button type="button" class="btn btn-sm btn-ghost" data-alert-dismiss="${esc(r.id)}">Remove from history</button>`;
      // 3.4.3: silence an open alert (no push while silenced, greyed in the bell)
      if (r.status === "open" && !r.push_only) {
        acts += r.silenced
          ? `<button type="button" class="btn btn-sm btn-ghost" data-alert-silence="cancel" data-id="${esc(r.id)}">Unsilence</button>`
          : `<span class="sys-alert-silence" role="group" aria-label="Silence this alert"><span class="muted">Silence</span>` +
            [["1h", "1 h"], ["8h", "8 h"], ["24h", "24 h"], ["resolved", "Until resolved"]].map(([v, l]) =>
              `<button type="button" class="btn btn-sm btn-ghost" data-alert-silence="${v}" data-id="${esc(r.id)}" title="${esc(v === "resolved" ? "No push until this alert resolves (its resolve is not pushed either)" : "No push for this alert for " + l)}">${esc(l)}</button>`).join("") +
            `</span>`;
      }
    }
    return `<div class="sys-alert-detail"><p class="incident-item-detail">${esc(r.detail || "No further detail.")}</p>${steps}` +
      `<dl class="trip-dl">${kv.join("")}</dl>${acts ? `<div class="sys-alert-acts">${acts}</div>` : ""}</div>`;
  }

  function renderAlertsRows() {
    const body = alertsEl("sys-alerts-body");
    if (!body) return;
    const rows = alertsPage.items.map((r, i) => {
      const open = alertsPage.open.has(r.id);
      const did = "sys-alert-d-" + i;
      const sevLabel = INCIDENT_SEV_LABEL[r.severity] || r.severity;
      const st = r.status === "open"
        ? (r.acknowledged ? "Open · acknowledged" : "Open")
        : (ALERT_STATUS_LABEL[r.status] || r.status);
      return `<tr class="trip-hist-row sys-alert-row${open ? " is-open" : ""}" data-id="${esc(r.id)}" data-sev="${esc(r.severity)}" data-status="${esc(r.status)}">
        <td class="sys-alert-title"><div class="incident-item${r.status === "resolved" ? " is-resolved" : ""}${r.silenced ? " is-silenced" : ""}" data-sev="${esc(r.severity)}"><span class="incident-dot" aria-hidden="true"></span><div class="incident-item-copy"><div class="incident-item-title">${esc(r.title)}</div><div class="incident-item-meta">${esc(sevLabel)} · ${esc(st)}${r.silenced ? " · " + esc(silencedText(r.silenced)) : ""}${r.occurrences > 1 ? ` · ${r.occurrences}× in history` : ""}</div></div></div></td>
        <td class="sys-alert-src">${esc(r.source_label)}</td>
        <td class="trip-hist-time"><span class="mono">${esc(formatDateTime(r.opened_at))}</span><span class="trip-age">${esc(formatRelative(r.opened_at))}</span></td>
        <td class="sys-alert-dur">${r.kind === "notification" ? '<span class="muted">—</span>' : esc(alertDuration(r.duration)) + (r.status === "open" ? ' <span class="muted">so far</span>' : "")}</td>
        <td class="sys-alert-push">${alertPushCell(r)}</td>
        <td class="td-right trip-hist-tog"><button type="button" class="btn btn-sm btn-ghost trip-more-btn" aria-expanded="${open ? "true" : "false"}" aria-controls="${did}">${TRIP_CHEV}<span>Details</span></button></td>
      </tr>` + (open ? `<tr class="trip-hist-details" id="${did}"><td colspan="6">${alertDetails(r)}</td></tr>` : "");
    });
    const filtered = alertsQuery().toString() !== "";
    body.innerHTML = rows.join("") ||
      `<tr><td colspan="6" class="empty trip-hist-empty"><strong>${filtered ? "No alerts match these filters" : "No alerts recorded"}</strong><span class="muted">${filtered ? "Clear the search or widen the status / severity / source filter." : "The router has not raised an incident yet - when one opens it appears here and in the bell."}</span></td></tr>`;
  }

  function fillAlertSources(list) {
    const sel = alertsEl("sys-alerts-src");
    if (!sel) return;
    const cur = sel.value;
    sel.innerHTML = `<option value="">All sources</option>` +
      (list || []).map((x) => `<option value="${esc(x.id)}">${esc(x.label)}</option>`).join("");
    if (cur && !(list || []).some((x) => x.id === cur)) sel.insertAdjacentHTML("beforeend", `<option value="${esc(cur)}">${esc(cur)}</option>`);
    sel.value = cur;
  }

  function alertsVisible() {
    const pane = document.querySelector('#view-system .fw-pane[data-sys-pane="alerts"]');
    return !!pane && !pane.hidden && state.activeView === "system";
  }

  // System > Alerts opened straight from a link or a reload runs before the
  // session check answers: wait for it instead of giving up (3.4.4).
  function alertsWhenAuthed(fn) {
    if (fn._twWait) return;
    let n = 0;
    fn._twWait = setInterval(() => {
      if (!state.authed && ++n <= 60) return;
      clearInterval(fn._twWait);
      fn._twWait = 0;
      if (state.authed) fn();
    }, 500);
  }

  // fetchJSON with a time limit: a request that never answers (the page was
  // open while the API restarted) must not leave a table on "Loading" forever.
  async function alertsFetch(url, ms = 15000) {
    const ctl = typeof AbortController === "function" ? new AbortController() : null;
    const timer = ctl ? setTimeout(() => ctl.abort(), ms) : 0;
    try { return await fetchJSON(url, ctl ? { signal: ctl.signal } : {}); }
    finally { clearTimeout(timer); }
  }

  async function refreshAlertsPage() {
    const body = alertsEl("sys-alerts-body");
    if (!body || alertsPage.busy) return;
    if (!state.authed) { alertsWhenAuthed(refreshAlertsPage); return; }
    alertsPage.busy = true;
    const q = alertsQuery();
    q.set("offset", alertsPage.offset);
    q.set("limit", alertsPage.limit);
    let d = null;
    try { d = await alertsFetch("/api/incidents/history?" + q.toString()); } catch (_) { d = null; } finally { alertsPage.busy = false; }
    if (!d || !d.ok) {
      if (!alertsPage.items.length) body.innerHTML = `<tr><td colspan="6" class="empty">The alert history could not be read. <button class="btn btn-sm" type="button" data-alerts-retry="history">Retry</button></td></tr>`;
      return;
    }
    alertsPage.total = d.total || 0;
    if (alertsPage.offset && alertsPage.offset >= alertsPage.total) {
      alertsPage.offset = Math.max(0, Math.floor((alertsPage.total - 1) / alertsPage.limit) * alertsPage.limit);
      refreshAlertsPage();
      return;
    }
    alertsPage.items = d.items || [];
    fillAlertSources(d.sources);
    renderAlertsRows();
    if (alertsPage.scrollTo) {
      const again = alertsPage.scrollTo;
      alertsPage.scrollTo = null;
      requestAnimationFrame(again);
    }
    const c = d.counts || {};
    const card = alertsEl("sys-alerts-card");
    if (card) card.dataset.state = c.critical_open ? "bad" : c.open ? "idle" : "ok";
    const chip = alertsEl("sys-alerts-chip");
    if (chip) chip.textContent = c.open ? `${c.open} open${c.critical_open ? ` · ${c.critical_open} critical` : ""}` : "All clear";
    const from = alertsPage.total ? alertsPage.offset + 1 : 0;
    const to = Math.min(alertsPage.offset + alertsPage.limit, alertsPage.total);
    const range = alertsEl("sys-alerts-range");
    if (range) range.textContent = alertsPage.total
      ? `${formatNumber(from)}–${formatNumber(to)} of ${formatNumber(alertsPage.total)} alerts`
      : "0 alerts";
    const prev = alertsEl("sys-alerts-prev"), next = alertsEl("sys-alerts-next");
    if (prev) prev.disabled = alertsPage.offset <= 0;
    if (next) next.disabled = to >= alertsPage.total;
    const ackAll = alertsEl("sys-alerts-ack-all");
    if (ackAll) ackAll.hidden = !isAdminUser() || !c.unacknowledged;
    const settings = alertsEl("sys-alerts-settings");
    if (settings) settings.hidden = false;
    const st = alertsEl("sys-alerts-status");
    const notice = st && st.querySelector('option[value="notice"]');
    if (notice) notice.hidden = !isAdminUser();
  }

  function bindAlertsPage() {
    const body = alertsEl("sys-alerts-body");
    if (!body) return;
    const again = () => { alertsPage.offset = 0; alertsPage.open.clear(); refreshAlertsPage(); };
    ["sys-alerts-status", "sys-alerts-sev", "sys-alerts-src"].forEach((id) => {
      const el = alertsEl(id);
      if (el) el.addEventListener("change", again);
    });
    const search = alertsEl("sys-alerts-q");
    if (search) search.addEventListener("input", () => { clearTimeout(alertsPage.timer); alertsPage.timer = setTimeout(again, 250); });
    const prev = alertsEl("sys-alerts-prev"), next = alertsEl("sys-alerts-next");
    if (prev) prev.addEventListener("click", () => { alertsPage.offset = Math.max(0, alertsPage.offset - alertsPage.limit); refreshAlertsPage(); });
    if (next) next.addEventListener("click", () => {
      if (alertsPage.offset + alertsPage.limit < alertsPage.total) { alertsPage.offset += alertsPage.limit; refreshAlertsPage(); }
    });
    const settings = alertsEl("sys-alerts-settings");
    if (settings) settings.addEventListener("click", () => openAlertsPage("settings"));
    const ackAll = alertsEl("sys-alerts-ack-all");
    if (ackAll) ackAll.addEventListener("click", async () => {
      ackAll.disabled = true;
      try {
        await postJSON("/api/incidents/ack-all", {});
        await Promise.all([refreshIncidents(), refreshAlertsPage()]);
      } catch (err) {
        showBanner(true, "Acknowledge all: " + err.message);
      } finally {
        ackAll.disabled = false;
      }
    });
    body.addEventListener("click", async (ev) => {
      const sil = ev.target.closest("[data-alert-silence]");
      if (sil) {
        sil.disabled = true;
        try {
          const r = await postJSON("/api/incidents/silence", { id: sil.dataset.id, duration: sil.dataset.alertSilence });
          if (!r.ok) throw new Error(r.error || "Not saved");
          await Promise.all([refreshIncidents(), refreshAlertsPage()]);
        } catch (err) {
          sil.disabled = false;
          showBanner(true, "Silence: " + err.message);
        }
        return;
      }
      const act = ev.target.closest("[data-alert-ack], [data-alert-dismiss]");
      if (act) {
        const dismiss = act.hasAttribute("data-alert-dismiss");
        const id = act.getAttribute(dismiss ? "data-alert-dismiss" : "data-alert-ack");
        if (dismiss && !(await window.twConfirm("Remove this resolved alert from the history? It disappears from the bell too."))) return;
        act.disabled = true;
        try {
          await postJSON(dismiss ? "/api/incidents/dismiss" : "/api/incidents/ack", { id });
          await Promise.all([refreshIncidents(), refreshAlertsPage()]);
        } catch (err) {
          act.disabled = false;
          showBanner(true, (dismiss ? "Remove alert: " : "Acknowledge: ") + err.message);
        }
        return;
      }
      const tr = ev.target.closest("tr.sys-alert-row");
      if (!tr) return;
      if (!ev.target.closest(".trip-more-btn") && (ev.target.closest("a, input, select, textarea, button") || String(window.getSelection() || ""))) return;
      const id = tr.dataset.id;
      if (alertsPage.open.has(id)) alertsPage.open.delete(id); else alertsPage.open.add(id);
      renderAlertsRows();
      const row = Array.from(body.querySelectorAll("tr.sys-alert-row")).find((x) => x.dataset.id === id);
      if (row && ev.target.closest(".trip-more-btn")) row.querySelector(".trip-more-btn").focus();
    });
  }

  // ---- System > Alerts > Alert types (3.4.3): one row per kind of alert, its mode ----
  const alertTypes = { data: null, busy: false, timer: 0 };
  const ATYPE_MODE_LABEL = { push: "Push + dashboard", dashboard: "Dashboard only", off: "Off" };

  async function refreshAlertTypes() {
    const body = alertsEl("sys-atypes-body");
    if (!body || alertTypes.busy) return;
    if (!state.authed) { alertsWhenAuthed(refreshAlertTypes); return; }
    alertTypes.busy = true;
    let d = null;
    try { d = await alertsFetch("/api/incidents/types"); } catch (_) { d = null; } finally { alertTypes.busy = false; }
    if (!d || !d.ok) {
      if (!alertTypes.data) body.innerHTML = `<tr><td colspan="3" class="empty">The alert types could not be read. <button class="btn btn-sm" type="button" data-alerts-retry="types">Retry</button></td></tr>`;
      return;
    }
    alertTypes.data = d;
    renderAlertTypes();
  }

  function atypeRow(t, admin) {
    const sevs = t.severities || [];
    const top = sevs[sevs.length - 1] || "warning";
    const tags = sevs.map((x) => `<span class="trip-tag trip-tag-quiet">${esc(INCIDENT_SEV_LABEL[x] || x)}</span>`).join("");
    const opts = ["push", "dashboard", "off"].filter((m) => m !== "off" || t.can_off || t.mode === "off")
      .map((m) => `<option value="${m}"${m === t.mode ? " selected" : ""}>${esc(ATYPE_MODE_LABEL[m])}</option>`).join("");
    const notes = [];
    if (t.fixed) notes.push("Set with “Push when the web server (nginx) is down” above");
    else if (!t.can_off) notes.push("Safety alert: can be kept off the phone, not switched off");
    if (t.below_min) notes.push("Under the minimum severity: not pushed");
    if (t.customised) notes.push("Default: " + (ATYPE_MODE_LABEL[t.default] || t.default));
    const dis = !admin || t.fixed ? " disabled" : "";
    return `<tr class="sys-atype-row${t.mode === "off" ? " is-off" : ""}" data-id="${esc(t.id)}" data-mode="${esc(t.mode)}">
        <td class="sys-alert-title"><div class="incident-item" data-sev="${esc(top)}"><span class="incident-dot" aria-hidden="true"></span><div class="incident-item-copy"><div class="incident-item-title">${esc(t.title)}</div><div class="incident-item-meta">${esc(t.description)}</div></div></div></td>
        <td class="sys-atype-sev">${tags}</td>
        <td class="sys-atype-mode"><select class="tw-select sys-atype-sel" data-atype="${esc(t.id)}" aria-label="${esc("Mode: " + t.title)}"${dis}>${opts}</select>${notes.length ? `<span class="sys-atype-note muted">${esc(notes.join(" · "))}</span>` : ""}</td>
      </tr>`;
  }

  function renderAlertTypes() {
    const d = alertTypes.data;
    const body = alertsEl("sys-atypes-body");
    if (!d || !body) return;
    const v = (id) => (alertsEl(id) || {}).value || "";
    const srcSel = alertsEl("sys-atypes-src");
    if (srcSel) {
      const cur = srcSel.value;
      srcSel.innerHTML = `<option value="">All sources</option>` +
        (d.groups || []).map((g) => `<option value="${esc(g.id)}">${esc(g.label)}</option>`).join("");
      srcSel.value = (d.groups || []).some((g) => g.id === cur) ? cur : "";
    }
    const q = v("sys-atypes-q").trim().toLowerCase(), src = v("sys-atypes-src"), mf = v("sys-atypes-mode");
    const admin = !!d.admin && isAdminUser();
    const keep = (t) => (!src || t.source === src) &&
      (!mf || (mf === "custom" ? t.customised : t.mode === mf)) &&
      (!q || [t.title, t.description, t.source_label, t.id].join(" ").toLowerCase().includes(q));
    let html = "";
    (d.groups || []).forEach((g) => {
      const rows = (d.types || []).filter((t) => t.source === g.id && keep(t));
      if (!rows.length) return;
      html += `<tr class="sys-atypes-group"><th colspan="3">${esc(g.label)}<span class="muted">${rows.length}</span></th></tr>` +
        rows.map((t) => atypeRow(t, admin)).join("");
    });
    body.innerHTML = html ||
      `<tr><td colspan="3" class="empty trip-hist-empty"><strong>No alert types match</strong><span class="muted">Clear the search or widen the source / mode filter.</span></td></tr>`;
    const all = d.types || [];
    const changed = all.filter((t) => t.customised).length;
    const chip = alertsEl("sys-atypes-chip");
    if (chip) chip.textContent = `${all.length} types` + (changed ? ` · ${changed} changed` : "");
    const msg = alertsEl("sys-atypes-msg");
    if (msg && !admin && !msg.textContent) msg.textContent = "Read-only: an admin can change the modes";
  }

  async function saveAlertType(sel) {
    const d = alertTypes.data;
    const t = d && (d.types || []).find((x) => x.id === sel.dataset.atype);
    if (!t) return;
    const mode = sel.value;
    const msg = alertsEl("sys-atypes-msg");
    if (mode === "off" && !(await window.twConfirm(`Switch off "${t.title}"? The router stops raising it; an open one closes without a push.`))) {
      sel.value = t.mode;
      return;
    }
    sel.disabled = true;
    if (msg) msg.textContent = "Saving…";
    try {
      const r = await postJSON("/api/alerts/types", { modes: { [t.id]: mode } });
      if (!r.ok) throw new Error(r.error || "Not saved");
      alertTypes.data = Object.assign({}, r, { admin: true });
      renderAlertTypes();
      if (msg) msg.textContent = `Saved: ${t.title} → ${ATYPE_MODE_LABEL[mode] || mode}`;
    } catch (err) {
      sel.value = t.mode;
      sel.disabled = false;
      if (msg) msg.textContent = err.message;
    }
  }

  function bindAlertTypes() {
    const body = alertsEl("sys-atypes-body");
    if (!body) return;
    ["sys-atypes-src", "sys-atypes-mode"].forEach((id) => {
      const el = alertsEl(id);
      if (el) el.addEventListener("change", renderAlertTypes);
    });
    const q = alertsEl("sys-atypes-q");
    if (q) q.addEventListener("input", () => { clearTimeout(alertTypes.timer); alertTypes.timer = setTimeout(renderAlertTypes, 200); });
    body.addEventListener("change", (ev) => {
      const sel = ev.target.closest("select.sys-atype-sel");
      if (sel) saveAlertType(sel);
    });
    document.addEventListener("click", (ev) => {
      const b = ev.target.closest("button[data-alerts-retry]");
      if (!b) return;
      b.disabled = true;
      if (b.dataset.alertsRetry === "types") refreshAlertTypes(); else refreshAlertsPage();
    });
  }

  async function loadAlertConfig() {
    if (!els.alertsSave) return;
    try {
      const d = await fetchJSON("/api/alerts/config");
      const c = d.config || {};
      els.alertsEnabled.checked = !!c.enabled;
      els.alertsWebhook.value = c.webhook_url || "";
      els.alertsNtfy.value = c.ntfy_url || "";
      els.alertsSeverity.value = c.min_severity || "warning";
      els.alertsResolved.checked = c.notify_resolved !== false;
      if (els.alertsWebDown) els.alertsWebDown.checked = c.notify_web_down !== false;
      if (els.alertsHint) {
        els.alertsHint.textContent = (c.webhook_url || c.ntfy_url)
          ? "External notifications configured"
          : "No external channel configured — in-app timeline is on";
      }
      if (els.alertsMsg) els.alertsMsg.textContent = "";
    } catch (err) {
      if (els.alertsMsg) els.alertsMsg.textContent = err.message;
    }
  }

  async function saveAlertConfig() {
    if (!els.alertsSave) return;
    els.alertsSave.disabled = true;
    if (els.alertsMsg) els.alertsMsg.textContent = "Saving…";
    try {
      const d = await postJSON("/api/alerts/config", {
        enabled: !!els.alertsEnabled.checked,
        webhook_url: els.alertsWebhook.value.trim(),
        ntfy_url: els.alertsNtfy.value.trim(),
        min_severity: els.alertsSeverity.value,
        notify_resolved: !!els.alertsResolved.checked,
        notify_web_down: els.alertsWebDown ? !!els.alertsWebDown.checked : true,
      });
      if (!d.ok) throw new Error(d.error || "Save failed");
      if (els.alertsHint) {
        els.alertsHint.textContent = (d.config.webhook_url || d.config.ntfy_url)
          ? "External notifications configured"
          : "No external channel configured — in-app timeline is on";
      }
      if (els.alertsMsg) els.alertsMsg.textContent = "Saved.";
    } catch (err) {
      if (els.alertsMsg) els.alertsMsg.textContent = err.message;
    } finally {
      els.alertsSave.disabled = false;
    }
  }

  async function testAlertConfig() {
    if (!els.alertsTest) return;
    els.alertsTest.disabled = true;
    if (els.alertsMsg) els.alertsMsg.textContent = "Sending test…";
    try {
      const d = await postJSON("/api/alerts/test", {});
      if (els.alertsMsg) els.alertsMsg.textContent = d.ok ? (d.message || "Test sent.") : (d.error || "Test failed.");
    } catch (err) {
      if (els.alertsMsg) els.alertsMsg.textContent = err.message;
    } finally {
      els.alertsTest.disabled = false;
    }
  }

  function bindAlertSettings() {
    if (els.alertsSave) els.alertsSave.addEventListener("click", saveAlertConfig);
    if (els.alertsTest) els.alertsTest.addEventListener("click", testAlertConfig);
  }

  function bindUserMenu() {
    const menu = els.userMenu, btn = els.userMenuBtn, pop = els.userMenuPop;
    if (!menu || !btn || !pop) return;
    const close = () => {
      pop.hidden = true;
      btn.setAttribute("aria-expanded", "false");
    };
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      const open = pop.hidden;
      pop.hidden = !open;
      btn.setAttribute("aria-expanded", open ? "true" : "false");
      if (open) {
        const first = pop.querySelector(".user-menu-item:not([hidden])");
        if (first) first.focus();
      }
    });
    document.addEventListener("click", (e) => {
      if (!menu.contains(e.target)) close();
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") close();
    });
  }

  function bindAuthActions() {
    bindUserMenu();
    bindIncidents();
    bindPluginCatalogInstalls();
    bindPluginSettings();

    els.loginForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const username = els.loginUser.value.trim();
      const password = els.loginPass.value;
      if (!username || !password) {
        setLoginError("Enter a username and password.");
        return;
      }
      els.loginBtn.disabled = true;
      setLoginError("");
      try {
        const payload = { username, password };
        if (!els.loginTotp.hidden) payload.totp_code = els.loginTotp.value.trim();
        const d = await postJSON(state.loginSetupMode ? "/api/auth/setup" : "/api/auth/login", payload);
        if (d.totp_required) {
          els.loginTotpLabel.hidden = false;
          els.loginTotp.hidden = false;
          els.loginBtn.textContent = "Verify & sign in";
          setLoginError("Enter the 6-digit code from your authenticator app.");
          try { els.loginTotp.focus(); } catch (err) { }
          return;
        }
        els.loginTotpLabel.hidden = true;
        els.loginTotp.hidden = true;
        els.loginTotp.value = "";
        els.loginBtn.textContent = "Sign in";
        els.loginPass.value = "";
        state.authed = true;
        state.role = d.role || "viewer";
        state.isOwner = !!d.is_owner;
        state.canManageUsers = !!d.can_manage_users;
        state.totpEnabled = !!d.totp_enabled;
        els.logoutBtn.hidden = false;
        state.username = d.username || username;
        els.acctHint.textContent = `Signed in as ${d.username || username} (${roleLabel()})`;
        applyDefaultPasswordWarning(d.default_password);
        applyRoleUI();
        if (state.canManageUsers && state.activeView === "settings") loadUsers();
        hideLoginGate();
        startDashboard();
        refreshReservations();
      } catch (err) {
        setLoginError(err.message);
      } finally {
        els.loginBtn.disabled = false;
      }
    });

    els.logoutBtn.addEventListener("click", async () => {
      try {
        await postJSON("/api/auth/logout", {});
      } catch (err) { }
      location.reload();
    });

    els.pwOpen.addEventListener("click", () => {
      const me = (state.users || []).find((u) => u.username === state.username);
      openUserModal(me || { username: state.username, owner: state.isOwner });
    });
  }

  function totpMsg(msg) {
    els.totpMsg.hidden = !msg;
    els.totpMsg.textContent = msg || "";
  }

  function updateTotpCard() {
    if (!els.totpCard) return;
    els.totpCard.hidden = !state.authed;
    const on = !!state.totpEnabled;
    els.totpBadge.textContent = on ? "2FA enabled" : "Not enabled";
    els.totpBadge.className = "badge" + (on ? " badge-ok" : "");
    els.totpStartBtn.hidden = on;
    els.totpEnroll.hidden = true;
    els.totpDisableRow.hidden = !on;
    if (els.totpDisableUser) els.totpDisableUser.value = state.username || "";
    els.totpCode.value = "";
    els.totpDisablePass.value = "";
    els.totpDisableCode.value = "";
    totpMsg("");
  }

  function renderTotpQr(uri) {
    const qr = (typeof qrcode !== "undefined") && qrcode(0, "M");
    if (!qr) return;
    qr.addData(uri);
    qr.make();
    els.totpQr.width = 240;
    els.totpQr.height = 240;
    const ctx = els.totpQr.getContext("2d");
    const img = qr.createDataURL(8, 4);
    const im = new Image();
    im.onload = () => {
      ctx.clearRect(0, 0, 240, 240);
      ctx.fillStyle = "#fff";
      ctx.fillRect(0, 0, 240, 240);
      ctx.drawImage(im, 0, 0, 240, 240);
    };
    im.src = img;
  }

  function bindTotpActions() {
    els.totpStartBtn.addEventListener("click", async () => {
      totpMsg("");
      els.totpStartBtn.disabled = true;
      try {
        const d = await postJSON("/api/auth/totp/setup", {});
        els.totpSecret.textContent = d.secret;
        renderTotpQr(d.uri);
        els.totpEnroll.hidden = false;
        try { els.totpCode.focus(); } catch (err) { }
      } catch (err) {
        totpMsg(err.message);
      } finally {
        els.totpStartBtn.disabled = false;
      }
    });

    els.totpCancelBtn.addEventListener("click", () => {
      els.totpEnroll.hidden = true;
      els.totpCode.value = "";
      totpMsg("");
    });

    els.totpConfirmBtn.addEventListener("click", async () => {
      const code = els.totpCode.value.trim();
      if (!/^\d{6}$/.test(code)) { totpMsg("Enter the 6-digit code from your app."); return; }
      els.totpConfirmBtn.disabled = true;
      totpMsg("");
      try {
        await postJSON("/api/auth/totp/confirm", { code });
        state.totpEnabled = true;
        updateTotpCard();
        if (state.canManageUsers) loadUsers();
      } catch (err) {
        totpMsg(err.message);
      } finally {
        els.totpConfirmBtn.disabled = false;
      }
    });

    els.totpDisableBtn.addEventListener("click", async () => {
      const current = els.totpDisablePass.value;
      const code = els.totpDisableCode.value.trim();
      if (!current) { totpMsg("Enter your current password."); return; }
      if (!/^\d{6}$/.test(code)) { totpMsg("Enter a 6-digit code."); return; }
      els.totpDisableBtn.disabled = true;
      totpMsg("");
      try {
        await postJSON("/api/auth/totp/disable", { current, code });
        state.totpEnabled = false;
        updateTotpCard();
        if (state.canManageUsers) loadUsers();
      } catch (err) {
        totpMsg(err.message);
      } finally {
        els.totpDisableBtn.disabled = false;
      }
    });
  }

  async function bootstrapAuth() {
    let d;
    try {
      d = await fetchJSON("/api/auth/session");
    } catch (err) {
      showLoginGate(false, "Cannot reach the dashboard API (" + err.message + ").");
      return;
    }
    if (!state.themeBootstrapped && d.active_theme && d.active_theme.colors) {
      state.allThemes = [Object.assign({ builtin: true }, d.active_theme)];
      applyTheme(d.active_theme.id, { persist: false, repaint: false });
    }
    if (!d.authenticated) {
      showLoginGate(!!d.setup_required);
      return;
    }
    state.authed = true;
    state.role = d.role || "viewer";
    state.isOwner = !!d.is_owner;
    state.canManageUsers = !!d.can_manage_users;
    state.totpEnabled = !!d.totp_enabled;
    state.routerLat = (d.router_lat != null) ? Number(d.router_lat) : null;
    state.routerLon = (d.router_lon != null) ? Number(d.router_lon) : null;
    els.logoutBtn.hidden = false;
    if (d.username) {
      state.username = d.username;
      els.acctHint.textContent = `Signed in as ${d.username} (${roleLabel()})`;
    }
    applyDefaultPasswordWarning(d.default_password);
    applyRoleUI();
    if (state.canManageUsers && state.activeView === "settings") loadUsers();
    startDashboard();
  }

  function startDashboard() {
    schedule();
    refresh();
    refreshDns();
    loadDnsUpstream();
    refreshDomains();
    refreshFirewall();
    refreshSecurity();
    refreshSuricata();
    refreshZeek();
    refreshZeekQuic();
    refreshCrowdsec();
    refreshCustomBlocklist();
    refreshBandwidth();
    refreshBlocklists();
    refreshSystem();
    refreshServices();
    refreshWireguard();
    refreshOverview();
    loadThemes();
    setInterval(refreshSystem, 60000);
    startLiveGraphs();
    // On a fresh login (no persisted session bootstrap) the router location is
    // not yet on state; fetch it so the attack map centers on the saved location.
    if (state.routerLat == null) {
      fetchJSON("/api/auth/session")
        .then((d) => {
          if (d.router_lat != null && d.router_lon != null) {
            state.routerLat = Number(d.router_lat);
            state.routerLon = Number(d.router_lon);
            if (els.routerLat) els.routerLat.value = state.routerLat;
            if (els.routerLon) els.routerLon.value = state.routerLon;
            applyRouterTarget();
          }
        })
        .catch(() => {});
    }
  }

  document.addEventListener("DOMContentLoaded", init);
})();

/* =========================================================================
   Table row caps (appended 2026-09-24)
   -------------------------------------------------------------------------
   Long list cards (CrowdSec alerts, custom blocklist, DHCP leases, firewall
   events…) used to render every row, so a single card could stretch a page
   to several screens. Each registered table now shows the first N rows and
   offers an inline "Show all / Show less" control.

   Implemented as a self-contained observer rather than by editing each
   renderer: every table here is re-rendered by writing tbody.innerHTML (and
   the search/chip filters re-render too), so a MutationObserver re-applies
   the cap automatically after any refresh, filter or poll — no render
   function needs to know this exists.

   Expanded state is keyed by table id and survives re-renders, so a table a
   user expanded stays expanded across the 30s auto-refresh.
   ========================================================================= */
(() => {
  "use strict";

  const DEFAULT_CAP = 25;

  // Tables that own a long, homogeneous list. Deliberately excluded:
  //   sec-countries-table / sec-ips-table → already capped at 25 by the
  //   renderer with their own "Show more" modal, and
  //   tm-table → lives in a fixed-height scroller (.tm-scroll).
  const CAPPED = [
    "cs-decisions-table",
    "cs-alerts-table",
    "cbl-table",
    "leases-table",
    "res-table",
    "bl-table",
    "wl-table",
    "dm-table",
    "fw-rules-table",
    "fw-events",
    "pf-table",
    "dmz-table",
    "wg-peers-table",
    "bw-clients-table",
    "sys-services",
    "sec-countries-table",
    "sec-ips-table",
    "tm-table",
    "cs-bouncers-table",
    "sec-zeek-table",
    "sec-quic-table",
    "sec-aide-table",
    "sec-honey-table",
    "sec-canary-table",
    "dev-threat-table",
    "dev-tune-table",
  ];

  const expanded = new Map();   // tableId -> bool
  const scheduled = new WeakSet();

  function rowsOf(tbody) {
    // The "showing N of M" footer row is never capped away; an expandable
    // detail row (.tw-detail-row, e.g. "What to do") follows its parent row.
    // Group header rows (.tw-group-row, e.g. one per network) are not counted either;
    // CSS hides a header whose first row is capped away.
    return Array.from(tbody.rows).filter((r) => !r.classList.contains("cs-more-row") && !r.classList.contains("tw-detail-row") && !r.classList.contains("tw-group-row"));
  }

  function capRow(r, on) {
    r.classList.toggle("tw-row-capped", on);
    const next = r.nextElementSibling;
    if (next && next.classList.contains("tw-detail-row")) next.classList.toggle("tw-row-capped", on);
  }

  function apply(table, cap) {
    const tbody = table.tBodies[0];
    if (!tbody) return;

    const id = table.id;
    const rows = rowsOf(tbody);
    const isOpen = expanded.get(id) === true;
    const bar = ensureBar(table);
    if (!bar) return;

    if (rows.length <= cap) {
      rows.forEach((r) => capRow(r, false));
      bar.hidden = true;
      return;
    }

    bar.hidden = false;
    rows.forEach((r, i) => {
      capRow(r, !isOpen && i >= cap);
    });

    const btn = bar.querySelector(".tw-more-btn");
    btn.setAttribute("aria-expanded", isOpen ? "true" : "false");
    btn.querySelector(".tw-more-label").textContent = isOpen ? "Show less" : "Show all";
    btn.querySelector(".tw-more-count").textContent = isOpen
      ? `${rows.length} shown`
      : `${cap} of ${rows.length}`;
  }

  function ensureBar(table) {
    const wrap = table.closest(".table-wrap");
    if (!wrap || !wrap.parentNode) return null;

    let bar = wrap.parentNode.querySelector(`:scope > .show-more-bar[data-tw-for="${table.id}"]`);
    if (bar) return bar;

    bar = document.createElement("div");
    bar.className = "show-more-bar";
    bar.dataset.twFor = table.id;
    bar.hidden = true;
    bar.innerHTML =
      '<button type="button" class="btn btn-ghost btn-sm tw-more-btn" aria-expanded="false">' +
      '<span class="tw-more-label">Show all</span>' +
      '<span class="tw-more-count"></span>' +
      '<span class="tw-more-chevron" aria-hidden="true"></span>' +
      "</button>";

    bar.querySelector(".tw-more-btn").addEventListener("click", () => {
      const open = expanded.get(table.id) === true;
      expanded.set(table.id, !open);
      if (!open) markReveal(table);
      apply(table, capFor(table));
    });

    wrap.insertAdjacentElement("afterend", bar);
    return bar;
  }

  // Stagger the rows that are about to appear (cap the delay so expanding a
  // 2000-row table doesn't animate for a minute).
  function markReveal(table) {
    const tbody = table.tBodies[0];
    if (!tbody) return;
    const cap = capFor(table);
    rowsOf(tbody).slice(cap).forEach((r, i) => {
      if (i > 24) return;
      r.style.setProperty("--tw-delay", `${Math.min(i * 18, 420)}ms`);
      r.classList.add("tw-row-reveal");
      r.addEventListener("animationend", () => {
        r.classList.remove("tw-row-reveal");
        r.style.removeProperty("--tw-delay");
      }, { once: true });
    });
  }

  function capFor(table) {
    const attr = parseInt(table.dataset.twCap || "", 10);
    return Number.isFinite(attr) && attr > 0 ? attr : DEFAULT_CAP;
  }

  function schedule(table) {
    if (scheduled.has(table)) return;
    scheduled.add(table);
    requestAnimationFrame(() => {
      scheduled.delete(table);
      apply(table, capFor(table));
    });
  }

  function attach(table) {
    if (!table.tBodies[0] || table.dataset.twCapped === "1") return;
    table.dataset.twCapped = "1";

    // Observed on the table with subtree:true rather than on the tbody, so the
    // cap survives a renderer that swaps the whole <tbody> out. Only childList
    // is watched — apply() changes classes/styles (attributes) and writes the
    // bar outside the table, so this can never re-trigger itself.
    new MutationObserver(() => schedule(table))
      .observe(table, { childList: true, subtree: true });
    schedule(table);
  }

  function init() {
    CAPPED.forEach((id) => {
      const el = document.getElementById(id);
      if (el && el.tagName === "TABLE") attach(el);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();

/* Topbar elevation: add .is-stuck once the page is scrolled so the frosted
   sticky header gains its bottom hairline. Passive + rAF-throttled. */
(function () {
  const bar = document.querySelector(".topbar");
  if (!bar) return;
  let queued = false;
  function sync() {
    queued = false;
    bar.classList.toggle("is-stuck", window.scrollY > 4);
  }
  window.addEventListener("scroll", () => {
    if (!queued) { queued = true; requestAnimationFrame(sync); }
  }, { passive: true });
  sync();
})();

/* Live tables: mirror each <th> heading onto its cells as data-label, so the
   responsive card layouts in polish.css can print field names without
   hard-coding them per table. Re-runs after every live render; only childList
   is observed, and labelling itself only writes attributes, so it can't loop. */
(function () {
  const views = ["view-security", "view-crowdsec", "view-firewall"]
    .map((id) => document.getElementById(id))
    .filter(Boolean);
  if (!views.length) return;
  const queued = new Map();

  function labelTables(view) {
    queued.set(view, false);
    view.querySelectorAll(".table-wrap table").forEach((table) => {
      const heads = Array.from(table.querySelectorAll("thead th"), (th) => th.textContent.trim());
      if (!heads.length) return;
      table.querySelectorAll("tbody td").forEach((td) => {
        const label = td.hasAttribute("colspan") ? "" : (heads[td.cellIndex] || "");
        if (label) {
          if (td.getAttribute("data-label") !== label) td.setAttribute("data-label", label);
        } else if (td.hasAttribute("data-label")) {
          td.removeAttribute("data-label");
        }
      });
    });
  }

  function schedule(view) {
    if (queued.get(view)) return;
    queued.set(view, true);
    requestAnimationFrame(() => labelTables(view));
  }

  views.forEach((view) => {
    new MutationObserver(() => schedule(view)).observe(view, { childList: true, subtree: true });
    schedule(view);
  });
})();

/* ── Animated top glow on every dashboard card ───────────────────────────── */
(function cardTopGlow() {
  "use strict";
  const SELECTOR = ".card, .ov-mon, .stat-card, .fw-card";
  let scheduled = false;

  function ensure() {
    document.querySelectorAll(SELECTOR).forEach((el) => {
      if (el.classList.contains("card-topglow-host") && el.querySelector(":scope > .card-topglow")) return;
      el.classList.add("card-topglow-host");
      const glow = document.createElement("span");
      glow.className = "card-topglow";
      glow.setAttribute("aria-hidden", "true");
      if (el.children.length > 1) {
        el.insertBefore(glow, el.lastElementChild);
      } else {
        el.appendChild(glow);
      }
    });
  }

  function schedule() {
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => {
      scheduled = false;
      ensure();
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", ensure, { once: true });
  } else {
    ensure();
  }
  // Only rescan when an added element is (or contains) a card; live text and
  // chart updates otherwise triggered a full-document scan on every tick.
  new MutationObserver((muts) => {
    for (const m of muts) {
      for (const n of m.addedNodes) {
        if (n.nodeType === 1 && (n.matches(SELECTOR) || n.querySelector(SELECTOR))) {
          schedule();
          return;
        }
      }
    }
  }).observe(document.body, { childList: true, subtree: true });
})();
