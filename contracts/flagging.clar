(define-constant CONTRACT_OWNER tx-sender)
(define-constant ERR_NOT_AUTHORIZED (err u100))
(define-constant ERR_INVALID_REPORT (err u101))
(define-constant ERR_ALREADY_FLAGGED (err u102))
(define-constant ERR_INVALID_THRESHOLD (err u103))
(define-constant ERR_INVALID_CONFIDENCE (err u104))
(define-constant ERR_FLAG_NOT_FOUND (err u105))
(define-constant ERR_INVALID_REASON (err u106))
(define-constant ERR_INVALID_WALLET (err u107))
(define-constant ERR_UPDATE_NOT_ALLOWED (err u108))
(define-constant ERR_INVALID_UPDATE_PARAM (err u109))
(define-constant ERR_MAX_FLAGS_EXCEEDED (err u110))
(define-constant ERR_INVALID_TIMESTAMP (err u111))
(define-constant ERR_AUTHORITY_NOT_SET (err u112))
(define-constant ERR_INVALID_VOTE_COUNT (err u113))
(define-constant ERR_FLAG_EXPIRED (err u114))
(define-constant ERR_INVALID_EXPIRY (err u115))
(define-constant ERR_INVALID_CATEGORY (err u116))
(define-constant ERR_INVALID_EVIDENCE (err u117))
(define-constant ERR_INSUFFICIENT_PRIVILEGE (err u118))
(define-constant ERR_PAUSED (err u119))
(define-constant ERR_INVALID_STATUS (err u120))

(define-constant FLAG_THRESHOLD u50)
(define-constant MAX_CONFIDENCE u100)
(define-constant MIN_CONFIDENCE u0)
(define-constant MAX_FLAGS u10000)
(define-constant DEFAULT_EXPIRY u1440)

(define-data-var flag-counter uint u0)
(define-data-var max-flags uint u10000)
(define-data-var authority-contract (optional principal) none)
(define-data-var system-paused bool false)
(define-data-var admin-privilege-level uint u10)

(define-map FlaggedWallets
  { wallet: principal }
  {
    report-id: uint,
    flag-time: uint,
    reason: (string-ascii 256),
    confidence: uint,
    vote-count: uint,
    expiry: uint,
    category: (string-ascii 50),
    evidence: (string-ascii 512),
    status: bool
  }
)

(define-map ReportStatus
  { report-id: uint }
  {
    vote-count: uint,
    approved: bool,
    flagged: bool,
    timestamp: uint,
    reporter: principal
  }
)

(define-map FlagUpdates
  { flag-id: uint }
  {
    update-reason: (string-ascii 256),
    update-confidence: uint,
    update-timestamp: uint,
    updater: principal
  }
)

(define-map WalletFlagsByCategory
  { category: (string-ascii 50), wallet: principal }
  uint
)

(define-read-only (get-flag-details (wallet principal))
  (map-get? FlaggedWallets { wallet: wallet })
)

(define-read-only (get-report-status (report-id uint))
  (map-get? ReportStatus { report-id: report-id })
)

(define-read-only (get-flag-update (flag-id uint))
  (map-get? FlagUpdates { flag-id: flag-id })
)

(define-read-only (get-wallet-flag-count-by-category (category (string-ascii 50)) (wallet principal))
  (default-to u0 (map-get? WalletFlagsByCategory { category: category, wallet: wallet }))
)

(define-read-only (is-wallet-flagged (wallet principal))
  (match (map-get? FlaggedWallets { wallet: wallet })
    details
    (if (get status details)
      (ok { flagged: true, details: details })
      (ok { flagged: false, details: details }))
    (ok { flagged: false, details: none })
  )
)

(define-private (validate-threshold (threshold uint))
  (if (and (> threshold u0) (<= threshold u100))
    (ok true)
    ERR_INVALID_THRESHOLD)
)

(define-private (validate-confidence (conf uint))
  (if (and (>= conf MIN_CONFIDENCE) (<= conf MAX_CONFIDENCE))
    (ok true)
    ERR_INVALID_CONFIDENCE)
)

(define-private (validate-reason (reason (string-ascii 256)))
  (if (and (> (len reason) u0) (<= (len reason) u256))
    (ok true)
    ERR_INVALID_REASON)
)

(define-private (validate-wallet (wallet principal))
  (if (not (is-eq wallet tx-sender))
    (ok true)
    ERR_INVALID_WALLET)
)

(define-private (validate-timestamp (ts uint))
  (if (>= ts block-height)
    (ok true)
    ERR_INVALID_TIMESTAMP)
)

(define-private (validate-expiry (exp uint))
  (if (> exp u0)
    (ok true)
    ERR_INVALID_EXPIRY)
)

(define-private (validate-category (cat (string-ascii 50)))
  (if (or (is-eq cat "phishing") (is-eq cat "scam") (is-eq cat "rugpull") (is-eq cat "malware"))
    (ok true)
    ERR_INVALID_CATEGORY)
)

(define-private (validate-evidence (ev (string-ascii 512)))
  (if (<= (len ev) u512)
    (ok true)
    ERR_INVALID_EVIDENCE)
)

(define-private (validate-vote-count (votes uint))
  (if (>= votes u0)
    (ok true)
    ERR_INVALID_VOTE_COUNT)
)

(define-private (validate-status (stat bool))
  (ok true)
)

(define-public (set-authority-contract (contract-principal principal))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    (asserts! (is-none (var-get authority-contract)) ERR_AUTHORITY_NOT_SET)
    (var-set authority-contract (some contract-principal))
    (ok true)
  )
)

(define-public (pause-system (pause bool))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    (var-set system-paused pause)
    (ok true)
  )
)

(define-public (set-max-flags (new-max uint))
  (begin
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    (asserts! (> new-max u0) ERR_INVALID_MAX_FLAGS_EXCEEDED)
    (var-set max-flags new-max)
    (ok true)
  )
)

(define-public (flag-wallet 
  (report-id uint) 
  (wallet principal) 
  (reason (string-ascii 256)) 
  (confidence uint)
  (expiry uint)
  (category (string-ascii 50))
  (evidence (string-ascii 512))
  (vote-count uint)
)
  (let
    (
      (report (unwrap! (map-get? ReportStatus { report-id: report-id }) ERR_INVALID_REPORT))
      (current-flag (map-get? FlaggedWallets { wallet: wallet }))
      (flag-id (var-get flag-counter))
      (authority (var-get authority-contract))
    )
    (asserts! (not (var-get system-paused)) ERR_PAUSED)
    (asserts! (is-some authority) ERR_AUTHORITY_NOT_SET)
    (asserts! (or (is-eq tx-sender (unwrap! authority ERR_AUTHORITY_NOT_SET)) (is-eq tx-sender (contract-call? .voting-contract get-voting-address)) (is-eq tx-sender (contract-call? .oracle-contract get-oracle-address))) ERR_NOT_AUTHORIZED)
    (try! (validate-wallet wallet))
    (try! (validate-reason reason))
    (try! (validate-confidence confidence))
    (try! (validate-expiry expiry))
    (try! (validate-category category))
    (try! (validate-evidence evidence))
    (try! (validate-vote-count vote-count))
    (asserts! (is-none current-flag) ERR_ALREADY_FLAGGED)
    (asserts! (>= vote-count FLAG_THRESHOLD) ERR_INVALID_REPORT)
    (asserts! (< flag-id (var-get max-flags)) ERR_MAX_FLAGS_EXCEEDED)
    (map-set ReportStatus
      { report-id: report-id }
      { vote-count: vote-count, approved: true, flagged: true, timestamp: block-height, reporter: tx-sender }
    )
    (map-set FlaggedWallets
      { wallet: wallet }
      { report-id: report-id, flag-time: block-height, reason: reason, confidence: confidence, vote-count: vote-count, expiry: (+ block-height expiry), category: category, evidence: evidence, status: true }
    )
    (map-set WalletFlagsByCategory
      { category: category, wallet: wallet }
      (+ (get-wallet-flag-count-by-category category wallet) u1)
    )
    (var-set flag-counter (+ flag-id u1))
    (print { event: "wallet-flagged", wallet: wallet, id: flag-id })
    (ok flag-id)
  )
)

(define-public (update-flag
  (wallet principal)
  (new-reason (string-ascii 256))
  (new-confidence uint)
)
  (let
    (
      (flag (unwrap! (map-get? FlaggedWallets { wallet: wallet }) ERR_FLAG_NOT_FOUND))
      (flag-id (get report-id flag))
    )
    (asserts! (not (var-get system-paused)) ERR_PAUSED)
    (asserts! (or (is-eq tx-sender CONTRACT_OWNER) (is-eq tx-sender (get reporter (unwrap! (get-report-status flag-id) ERR_INVALID_REPORT)))) ERR_NOT_AUTHORIZED)
    (try! (validate-reason new-reason))
    (try! (validate-confidence new-confidence))
    (asserts! (<= block-height (get expiry flag)) ERR_FLAG_EXPIRED)
    (map-set FlaggedWallets
      { wallet: wallet }
      (merge flag { reason: new-reason, confidence: new-confidence })
    )
    (map-set FlagUpdates
      { flag-id: flag-id }
      { update-reason: new-reason, update-confidence: new-confidence, update-timestamp: block-height, updater: tx-sender }
    )
    (print { event: "flag-updated", wallet: wallet, id: flag-id })
    (ok true)
  )
)

(define-public (remove-flag (wallet principal))
  (let
    (
      (flag (unwrap! (map-get? FlaggedWallets { wallet: wallet }) ERR_FLAG_NOT_FOUND))
      (category (get category flag))
    )
    (asserts! (not (var-get system-paused)) ERR_PAUSED)
    (asserts! (is-eq tx-sender CONTRACT_OWNER) ERR_NOT_AUTHORIZED)
    (map-set FlaggedWallets
      { wallet: wallet }
      (merge flag { status: false })
    )
    (map-set WalletFlagsByCategory
      { category: category, wallet: wallet }
      (if (> (get-wallet-flag-count-by-category category wallet) u0)
        (- (get-wallet-flag-count-by-category category wallet) u1)
        u0)
    )
    (print { event: "flag-removed", wallet: wallet })
    (ok true)
  )
)

(define-public (get-flag-count)
  (ok (var-get flag-counter))
)

(define-public (check-flag-expiry (wallet principal))
  (match (map-get? FlaggedWallets { wallet: wallet })
    details
    (ok (> (get expiry details) block-height))
    (err ERR_FLAG_NOT_FOUND)
  )
)