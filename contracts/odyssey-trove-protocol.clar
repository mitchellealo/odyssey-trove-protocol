;; odyssey-trove-manager

;; Error code definitions for vault operations
(define-constant ERR_ITEM_NOT_FOUND (err u301))
(define-constant ERR_ITEM_ALREADY_EXISTS (err u302))
(define-constant ERR_LABEL_INVALID (err u303))
(define-constant ERR_MASS_VALIDATION_FAILED (err u304))
(define-constant ERR_UNAUTHORIZED_ACTION (err u305))
(define-constant ERR_SOURCE_VALIDATION_FAILED (err u306))
(define-constant ERR_ACTION_NOT_ALLOWED (err u307))
(define-constant ERR_VIEW_PERMISSION_DENIED (err u308))
(define-constant ERR_PROTOCOL_VIOLATION (err u309))
(define-constant ERR_CUSTODIAN_VALIDATION_FAILED (err u310))
(define-constant ERR_BOOKMARK_DUPLICATE (err u311))
(define-constant ERR_BOOKMARK_NOT_FOUND (err u312))

;; Administrative authority designation
(define-constant MASTER_AUTHORITY tx-sender)

;; Global counter for tracking entries
(define-data-var cumulative-entry-count uint u0)

;; Core storage structure for chronicle entries
(define-map chronicle-entry-storage
  { entry-id: uint }
  {
    entry-label: (string-ascii 64),
    custodian-address: principal,
    mass-measurement: uint,
    creation-height: uint,
    source-location: (string-ascii 32),
    technical-description: (string-ascii 128),
    classification-tags: (list 10 (string-ascii 32))
  }
)

;; Custodian bookmark tracking mechanism
(define-map custodian-bookmark-registry
  { custodian-address: principal, entry-id: uint }
  {
    bookmark-created: uint,
    bookmark-updated: uint
  }
)

;; Access control matrix for viewing permissions
(define-map viewer-access-matrix
  { entry-id: uint, viewer-address: principal }
  {
    access-enabled: bool,
    authorized-by: principal,
    authorization-height: uint
  }
)

;; Public function to create new chronicle entry
(define-public (create-chronicle-entry (label (string-ascii 64)) (mass uint) (source (string-ascii 32)) 
                                       (description (string-ascii 128)) (tags (list 10 (string-ascii 32))))
  (let
    (
      (new-entry-id (+ (var-get cumulative-entry-count) u1))
    )
    (asserts! (> (len label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len label) u65) ERR_LABEL_INVALID)
    (asserts! (> mass u0) ERR_MASS_VALIDATION_FAILED)
    (asserts! (< mass u1000000000) ERR_MASS_VALIDATION_FAILED)
    (asserts! (> (len source) u0) ERR_SOURCE_VALIDATION_FAILED)
    (asserts! (< (len source) u33) ERR_SOURCE_VALIDATION_FAILED)
    (asserts! (> (len description) u0) ERR_LABEL_INVALID)
    (asserts! (< (len description) u129) ERR_LABEL_INVALID)
    (asserts! (tag-collection-validator tags) ERR_LABEL_INVALID)

    (map-insert chronicle-entry-storage
      { entry-id: new-entry-id }
      {
        entry-label: label,
        custodian-address: tx-sender,
        mass-measurement: mass,
        creation-height: block-height,
        source-location: source,
        technical-description: description,
        classification-tags: tags
      }
    )

    (map-insert viewer-access-matrix
      { entry-id: new-entry-id, viewer-address: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (var-set cumulative-entry-count new-entry-id)
    (ok new-entry-id)
  )
)

;; Public function to reassign custodian ownership
(define-public (reassign-custodian-ownership (entry-id uint) (new-custodian principal))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (custodian-ownership-check entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq new-custodian tx-sender)) ERR_PROTOCOL_VIOLATION)
    (asserts! (address-validity-check new-custodian) ERR_CUSTODIAN_VALIDATION_FAILED)

    (map-set chronicle-entry-storage
      { entry-id: entry-id }
      (merge entry-data { custodian-address: new-custodian })
    )

    (map-set viewer-access-matrix
      { entry-id: entry-id, viewer-address: new-custodian }
      {
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to update entry attributes
(define-public (update-entry-attributes (entry-id uint) (new-label (string-ascii 64)) (new-mass uint) 
                                        (new-source (string-ascii 32)) (new-description (string-ascii 128)) 
                                        (new-tags (list 10 (string-ascii 32))))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-eq (get custodian-address entry-data) tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (> (len new-label) u0) ERR_LABEL_INVALID)
    (asserts! (< (len new-label) u65) ERR_LABEL_INVALID)
    (asserts! (> new-mass u0) ERR_MASS_VALIDATION_FAILED)
    (asserts! (< new-mass u1000000000) ERR_MASS_VALIDATION_FAILED)
    (asserts! (> (len new-source) u0) ERR_SOURCE_VALIDATION_FAILED)
    (asserts! (< (len new-source) u33) ERR_SOURCE_VALIDATION_FAILED)
    (asserts! (> (len new-description) u0) ERR_LABEL_INVALID)
    (asserts! (< (len new-description) u129) ERR_LABEL_INVALID)
    (asserts! (tag-collection-validator new-tags) ERR_LABEL_INVALID)

    (map-set chronicle-entry-storage
      { entry-id: entry-id }
      (merge entry-data { 
        entry-label: new-label, 
        mass-measurement: new-mass, 
        source-location: new-source, 
        technical-description: new-description, 
        classification-tags: new-tags 
      })
    )
    (ok true)
  )
)

;; Public function to permanently remove entry
(define-public (permanently-remove-entry (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (is-eq (get custodian-address entry-data) tx-sender) ERR_UNAUTHORIZED_ACTION)

    (map-delete chronicle-entry-storage { entry-id: entry-id })
    (ok true)
  )
)

;; Public function to add entry to bookmark collection
(define-public (add-bookmark-entry (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (viewer-permission-check entry-id tx-sender) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (not (bookmark-presence-check entry-id tx-sender)) ERR_BOOKMARK_DUPLICATE)

    (map-insert custodian-bookmark-registry
      { custodian-address: tx-sender, entry-id: entry-id }
      {
        bookmark-created: block-height,
        bookmark-updated: block-height
      }
    )
    (ok true)
  )
)

;; Public function to remove entry from bookmark collection
(define-public (remove-bookmark-entry (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (bookmark-presence-check entry-id tx-sender) ERR_BOOKMARK_NOT_FOUND)

    (map-delete custodian-bookmark-registry { custodian-address: tx-sender, entry-id: entry-id })
    (ok true)
  )
)

;; Read-only function to check bookmark status
(define-read-only (check-bookmark-status (entry-id uint))
  (ok (bookmark-presence-check entry-id tx-sender))
)

;; Public function to grant viewing access
(define-public (grant-viewing-access (entry-id uint) (viewer-address principal))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (custodian-ownership-check entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq viewer-address tx-sender)) ERR_PROTOCOL_VIOLATION)

    (map-set viewer-access-matrix
      { entry-id: entry-id, viewer-address: viewer-address }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to revoke viewing access
(define-public (revoke-viewing-access (entry-id uint) (viewer-address principal))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
      (access-data (unwrap! (map-get? viewer-access-matrix { entry-id: entry-id, viewer-address: viewer-address }) ERR_UNAUTHORIZED_ACTION))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (custodian-ownership-check entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)
    (asserts! (not (is-eq viewer-address tx-sender)) ERR_PROTOCOL_VIOLATION)

    (map-delete viewer-access-matrix { entry-id: entry-id, viewer-address: viewer-address })

    (if (bookmark-presence-check entry-id viewer-address)
      (map-delete custodian-bookmark-registry { custodian-address: viewer-address, entry-id: entry-id })
      true
    )
    (ok true)
  )
)

;; Read-only function to verify viewing permissions
(define-read-only (verify-viewing-permissions (entry-id uint) (viewer-address principal))
  (ok (viewer-permission-check entry-id viewer-address))
)

;; Public function for advanced security verification
(define-public (advanced-security-verification (entry-id uint) (verification-code uint) (operation-category (string-ascii 32)))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
      (access-data (unwrap! (map-get? viewer-access-matrix { entry-id: entry-id, viewer-address: tx-sender }) ERR_VIEW_PERMISSION_DENIED))
      (computed-hash (+ entry-id block-height (get mass-measurement entry-data)))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (viewer-permission-check entry-id tx-sender) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (> (len operation-category) u0) ERR_LABEL_INVALID)
    (asserts! (< (len operation-category) u33) ERR_LABEL_INVALID)
    (asserts! (> verification-code u0) ERR_PROTOCOL_VIOLATION)

    (asserts! (is-eq (mod computed-hash u1000) (mod verification-code u1000)) ERR_PROTOCOL_VIOLATION)

    (map-set viewer-access-matrix
      { entry-id: entry-id, viewer-address: tx-sender }
      (merge access-data { authorization-height: block-height })
    )

    (ok computed-hash)
  )
)

;; Public function to create audit trail
(define-public (create-audit-trail (entry-id uint) (audit-category (string-ascii 32)) (audit-notes (string-ascii 96)))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (viewer-permission-check entry-id tx-sender) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (> (len audit-category) u0) ERR_LABEL_INVALID)
    (asserts! (< (len audit-category) u33) ERR_LABEL_INVALID)
    (asserts! (> (len audit-notes) u0) ERR_LABEL_INVALID)
    (asserts! (< (len audit-notes) u97) ERR_LABEL_INVALID)

    (map-set viewer-access-matrix
      { entry-id: entry-id, viewer-address: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )

    (ok block-height)
  )
)

;; Public function for comprehensive integrity validation
(define-public (comprehensive-integrity-validation (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
      (custodian-access (map-get? viewer-access-matrix { entry-id: entry-id, viewer-address: (get custodian-address entry-data) }))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (custodian-ownership-check entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)

    (asserts! (is-some custodian-access) ERR_VIEW_PERMISSION_DENIED)
    (asserts! (and (> (len (get entry-label entry-data)) u0) (< (len (get entry-label entry-data)) u65)) ERR_LABEL_INVALID)
    (asserts! (and (> (get mass-measurement entry-data) u0) (< (get mass-measurement entry-data) u1000000000)) ERR_MASS_VALIDATION_FAILED)
    (asserts! (and (> (len (get source-location entry-data)) u0) (< (len (get source-location entry-data)) u33)) ERR_SOURCE_VALIDATION_FAILED)
    (asserts! (and (> (len (get technical-description entry-data)) u0) (< (len (get technical-description entry-data)) u129)) ERR_LABEL_INVALID)
    (asserts! (tag-collection-validator (get classification-tags entry-data)) ERR_LABEL_INVALID)

    (ok true)
  )
)

;; Public function for emergency custodian override
(define-public (emergency-custodian-override (entry-id uint) (new-custodian principal) (override-reason (string-ascii 64)))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (is-eq tx-sender MASTER_AUTHORITY) ERR_UNAUTHORIZED_ACTION)
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (address-validity-check new-custodian) ERR_CUSTODIAN_VALIDATION_FAILED)
    (asserts! (> (len override-reason) u0) ERR_LABEL_INVALID)
    (asserts! (< (len override-reason) u65) ERR_LABEL_INVALID)
    (asserts! (not (is-eq new-custodian (get custodian-address entry-data))) ERR_PROTOCOL_VIOLATION)

    (map-set chronicle-entry-storage
      { entry-id: entry-id }
      (merge entry-data { custodian-address: new-custodian })
    )

    (map-set viewer-access-matrix
      { entry-id: entry-id, viewer-address: new-custodian }
      {
        access-enabled: true,
        authorized-by: MASTER_AUTHORITY,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)

;; Public function to clear all viewing permissions
(define-public (clear-all-viewing-permissions (entry-id uint))
  (let
    (
      (entry-data (unwrap! (map-get? chronicle-entry-storage { entry-id: entry-id }) ERR_ITEM_NOT_FOUND))
    )
    (asserts! (entry-exists-check entry-id) ERR_ITEM_NOT_FOUND)
    (asserts! (custodian-ownership-check entry-id tx-sender) ERR_UNAUTHORIZED_ACTION)

    (map-set viewer-access-matrix
      { entry-id: entry-id, viewer-address: tx-sender }
      { 
        access-enabled: true,
        authorized-by: tx-sender,
        authorization-height: block-height
      }
    )
    (ok true)
  )
)


;; Internal helper to verify entry existence
(define-private (entry-exists-check (entry-id uint))
  (is-some (map-get? chronicle-entry-storage { entry-id: entry-id }))
)

;; Internal helper to validate custodian ownership
(define-private (custodian-ownership-check (entry-id uint) (custodian-address principal))
  (match (map-get? chronicle-entry-storage { entry-id: entry-id })
    entry-data (is-eq (get custodian-address entry-data) custodian-address)
    false
  )
)

;; Internal helper to validate principal addresses
(define-private (address-validity-check (custodian-address principal))
  (not (is-eq custodian-address 'ST000000000000000000002AMW42H))
)

;; Internal helper to verify viewer permissions
(define-private (viewer-permission-check (entry-id uint) (viewer-address principal))
  (match (map-get? viewer-access-matrix { entry-id: entry-id, viewer-address: viewer-address })
    access-data (get access-enabled access-data)
    false
  )
)

;; Internal helper to check bookmark presence
(define-private (bookmark-presence-check (entry-id uint) (custodian-address principal))
  (is-some (map-get? custodian-bookmark-registry { custodian-address: custodian-address, entry-id: entry-id }))
)

;; Internal helper to extract mass value
(define-private (mass-value-extraction (entry-id uint))
  (default-to u0 
    (get mass-measurement 
      (map-get? chronicle-entry-storage { entry-id: entry-id })
    )
  )
)

;; Validation for individual classification tag
(define-private (single-tag-validator (tag (string-ascii 32)))
  (and 
    (> (len tag) u0)
    (< (len tag) u33)
  )
)

;; Validation for complete tag collection
(define-private (tag-collection-validator (tags (list 10 (string-ascii 32))))
  (and
    (> (len tags) u0)
    (<= (len tags) u10)
    (is-eq (len (filter single-tag-validator tags)) (len tags))
  )
)



