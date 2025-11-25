;; Healthcare Prescription Tracking System Smart Contract
;; Decentralized prescription management platform for secure tracking of medication orders
;; Enables healthcare providers to issue prescriptions, pharmacies to dispense medications,
;; and administrators to monitor the entire prescription lifecycle with fraud detection

;; Error constants for access control and validation
(define-constant ERR-UNAUTHORIZED-ACCESS (err u1001))
(define-constant ERR-PRESCRIPTION-NOT-FOUND (err u1002))
(define-constant ERR-PRESCRIPTION-EXPIRED (err u1003))
(define-constant ERR-PRESCRIPTION-ALREADY-FILLED (err u1004))
(define-constant ERR-INVALID-DOCTOR (err u1005))
(define-constant ERR-INVALID-PHARMACY (err u1006))
(define-constant ERR-INSUFFICIENT-REFILLS (err u1007))
(define-constant ERR-INVALID-PATIENT (err u1008))
(define-constant ERR-PRESCRIPTION-ALREADY-EXISTS (err u1009))
(define-constant ERR-INVALID-DOSAGE (err u1010))
(define-constant ERR-INVALID-QUANTITY (err u1011))
(define-constant ERR-DOCTOR-NOT-REGISTERED (err u1012))
(define-constant ERR-PHARMACY-NOT-REGISTERED (err u1013))
(define-constant ERR-PATIENT-NOT-REGISTERED (err u1014))
(define-constant ERR-INVALID-MEDICATION (err u1015))
(define-constant ERR-PRESCRIPTION-SUSPENDED (err u1016))
(define-constant ERR-INVALID-INPUT (err u1017))

;; Contract owner and administrator principals
(define-data-var owner-principal principal tx-sender)
(define-data-var admin-principal principal tx-sender)

;; Global counters for generating unique identifiers
(define-data-var next-prescription-id uint u1)
(define-data-var next-alert-id uint u1)
(define-data-var next-fill-id uint u1)

;; Stores prescription details including medication, patient, and refill information
(define-map prescriptions
  { prescription-id: uint }
  {
    doctor: principal,
    patient: principal,
    medication: (string-ascii 100),
    dosage: (string-ascii 50),
    quantity: uint,
    refills-left: uint,
    issued-at: uint,
    expires-at: uint,
    filled: bool,
    pharmacy: (optional principal),
    filled-at: (optional uint),
    active: bool,
    notes: (string-ascii 200)
  }
)

;; Registry of licensed healthcare providers authorized to prescribe medications
(define-map doctors
  { doctor-principal: principal }
  {
    name: (string-ascii 100),
    license: (string-ascii 50),
    specialty: (string-ascii 100),
    active: bool,
    registered-at: uint
  }
)

;; Registry of licensed pharmacies authorized to dispense prescriptions
(define-map pharmacies
  { pharmacy-principal: principal }
  {
    name: (string-ascii 100),
    license: (string-ascii 50),
    address: (string-ascii 200),
    active: bool,
    registered-at: uint
  }
)

;; Registry of patients with medical information and insurance details
(define-map patients
  { patient-principal: principal }
  {
    name: (string-ascii 100),
    birth-date: uint,
    insurance: (string-ascii 50),
    allergies: (string-ascii 200),
    active: bool,
    registered-at: uint
  }
)

;; Approved medication database with dosage limits and authorization requirements
(define-map medications
  { medication-name: (string-ascii 100) }
  {
    generic-name: (string-ascii 100),
    drug-class: (string-ascii 50),
    needs-authorization: bool,
    max-daily-dosage: uint,
    controlled: bool
  }
)

;; Historical record of all prescription fills with pharmacist and timestamp details
(define-map fill-history
  { prescription-id: uint, fill-number: uint }
  {
    pharmacy: principal,
    timestamp: uint,
    quantity: uint,
    pharmacist: principal,
    notes: (string-ascii 200)
  }
)

;; Fraud alerts and suspicious activity reports for investigation
(define-map alerts
  { alert-id: uint }
  {
    prescription-id: uint,
    category: (string-ascii 50),
    description: (string-ascii 200),
    reporter: principal,
    timestamp: uint,
    resolved: bool
  }
)

;; Validates that a string has content (length greater than zero)
(define-private (is-valid-string-100 (text (string-ascii 100)))
  (> (len text) u0)
)

;; Validates that a 50-character string has content
(define-private (is-valid-string-50 (text (string-ascii 50)))
  (> (len text) u0)
)

;; Validates that a 200-character string has content
(define-private (is-valid-string-200 (text (string-ascii 200)))
  (> (len text) u0)
)

;; Validates that a principal address is not the zero address
(define-private (is-valid-principal (addr principal))
  (not (is-eq addr 'SP000000000000000000002Q6VF78))
)

;; Validates that a number is positive (greater than zero)
(define-private (is-positive (value uint))
  (> value u0)
)

;; Checks if the transaction sender is the contract owner
(define-private (is-owner)
  (is-eq tx-sender (var-get owner-principal))
)

;; Checks if the transaction sender has administrative privileges
(define-private (is-admin)
  (or (is-owner) (is-eq tx-sender (var-get admin-principal)))
)

;; Checks if a doctor is registered and has an active status
(define-private (is-doctor-active (doctor principal))
  (match (map-get? doctors { doctor-principal: doctor })
    doctor-data (get active doctor-data)
    false
  )
)

;; Checks if a pharmacy is registered and has an active status
(define-private (is-pharmacy-active (pharmacy principal))
  (match (map-get? pharmacies { pharmacy-principal: pharmacy })
    pharmacy-data (get active pharmacy-data)
    false
  )
)

;; Checks if a patient is registered and has an active status
(define-private (is-patient-active (patient principal))
  (match (map-get? patients { patient-principal: patient })
    patient-data (get active patient-data)
    false
  )
)

;; Checks if a medication exists in the approved formulary
(define-private (is-medication-approved (medication (string-ascii 100)))
  (is-some (map-get? medications { medication-name: medication }))
)

;; Validates that a prescription is active, not expired, and has refills remaining
(define-private (is-prescription-valid (prescription-id uint))
  (match (map-get? prescriptions { prescription-id: prescription-id })
    rx
      (and
        (get active rx)
        (< block-height (get expires-at rx))
        (> (get refills-left rx) u0)
      )
    false
  )
)

;; Checks if a prescription has passed its expiration block height
(define-private (has-prescription-expired (prescription-id uint))
  (match (map-get? prescriptions { prescription-id: prescription-id })
    rx (>= block-height (get expires-at rx))
    true
  )
)

;; Registers a new doctor with credentials and specialty information
(define-public (add-doctor 
  (doctor principal)
  (doctor-name (string-ascii 100))
  (license-number (string-ascii 50))
  (specialty (string-ascii 100))
)
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal doctor) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-100 doctor-name) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-50 license-number) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-100 specialty) ERR-INVALID-INPUT)
    (asserts! (is-none (map-get? doctors { doctor-principal: doctor })) ERR-PRESCRIPTION-ALREADY-EXISTS)
    (ok (map-set doctors
      { doctor-principal: doctor }
      {
        name: doctor-name,
        license: license-number,
        specialty: specialty,
        active: true,
        registered-at: block-height
      }
    ))
  )
)

;; Deactivates a doctor's ability to prescribe medications
(define-public (deactivate-doctor (doctor principal))
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal doctor) ERR-INVALID-INPUT)
    (match (map-get? doctors { doctor-principal: doctor })
      doctor-data
        (ok (map-set doctors
          { doctor-principal: doctor }
          (merge doctor-data { active: false })
        ))
      ERR-INVALID-DOCTOR
    )
  )
)

;; Registers a new pharmacy with license and location information
(define-public (add-pharmacy
  (pharmacy principal)
  (pharmacy-name (string-ascii 100))
  (license-number (string-ascii 50))
  (location (string-ascii 200))
)
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal pharmacy) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-100 pharmacy-name) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-50 license-number) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-200 location) ERR-INVALID-INPUT)
    (asserts! (is-none (map-get? pharmacies { pharmacy-principal: pharmacy })) ERR-PRESCRIPTION-ALREADY-EXISTS)
    (ok (map-set pharmacies
      { pharmacy-principal: pharmacy }
      {
        name: pharmacy-name,
        license: license-number,
        address: location,
        active: true,
        registered-at: block-height
      }
    ))
  )
)

;; Deactivates a pharmacy's ability to dispense prescriptions
(define-public (deactivate-pharmacy (pharmacy principal))
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal pharmacy) ERR-INVALID-INPUT)
    (match (map-get? pharmacies { pharmacy-principal: pharmacy })
      pharmacy-data
        (ok (map-set pharmacies
          { pharmacy-principal: pharmacy }
          (merge pharmacy-data { active: false })
        ))
      ERR-INVALID-PHARMACY
    )
  )
)

;; Registers a new patient with personal and medical information
(define-public (add-patient
  (patient principal)
  (patient-name (string-ascii 100))
  (birth-date uint)
  (insurance-id (string-ascii 50))
  (allergy-list (string-ascii 200))
)
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal patient) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-100 patient-name) ERR-INVALID-INPUT)
    (asserts! (is-positive birth-date) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-50 insurance-id) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-200 allergy-list) ERR-INVALID-INPUT)
    (asserts! (is-none (map-get? patients { patient-principal: patient })) ERR-PRESCRIPTION-ALREADY-EXISTS)
    (ok (map-set patients
      { patient-principal: patient }
      {
        name: patient-name,
        birth-date: birth-date,
        insurance: insurance-id,
        allergies: allergy-list,
        active: true,
        registered-at: block-height
      }
    ))
  )
)

;; Adds a medication to the approved formulary with safety parameters
(define-public (add-medication
  (medication-name (string-ascii 100))
  (generic (string-ascii 100))
  (drug-class (string-ascii 50))
  (requires-auth bool)
  (max-dosage uint)
  (is-controlled bool)
)
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-string-100 medication-name) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-100 generic) ERR-INVALID-INPUT)
    (asserts! (is-valid-string-50 drug-class) ERR-INVALID-INPUT)
    (asserts! (is-positive max-dosage) ERR-INVALID-INPUT)
    (ok (map-set medications
      { medication-name: medication-name }
      {
        generic-name: generic,
        drug-class: drug-class,
        needs-authorization: requires-auth,
        max-daily-dosage: max-dosage,
        controlled: is-controlled
      }
    ))
  )
)

;; Creates a new prescription with medication details and refill information
(define-public (create-prescription
  (patient principal)
  (medication (string-ascii 100))
  (dosage (string-ascii 50))
  (quantity uint)
  (refills uint)
  (valid-days uint)
  (instructions (string-ascii 200))
)
  (let
    (
      (new-id (var-get next-prescription-id))
      (expiration (+ block-height valid-days))
    )
    (begin
      (asserts! (is-doctor-active tx-sender) ERR-DOCTOR-NOT-REGISTERED)
      (asserts! (is-valid-principal patient) ERR-INVALID-INPUT)
      (asserts! (is-patient-active patient) ERR-PATIENT-NOT-REGISTERED)
      (asserts! (is-valid-string-100 medication) ERR-INVALID-INPUT)
      (asserts! (is-medication-approved medication) ERR-INVALID-MEDICATION)
      (asserts! (is-valid-string-50 dosage) ERR-INVALID-INPUT)
      (asserts! (is-positive quantity) ERR-INVALID-QUANTITY)
      (asserts! (>= refills u0) ERR-INVALID-INPUT)
      (asserts! (is-positive valid-days) ERR-PRESCRIPTION-EXPIRED)
      (asserts! (is-valid-string-200 instructions) ERR-INVALID-INPUT)
      (map-set prescriptions
        { prescription-id: new-id }
        {
          doctor: tx-sender,
          patient: patient,
          medication: medication,
          dosage: dosage,
          quantity: quantity,
          refills-left: refills,
          issued-at: block-height,
          expires-at: expiration,
          filled: false,
          pharmacy: none,
          filled-at: none,
          active: true,
          notes: instructions
        }
      )
      (var-set next-prescription-id (+ new-id u1))
      (ok new-id)
    )
  )
)

;; Returns prescription validity status and verification information
(define-read-only (check-prescription (prescription-id uint))
  (begin
    (asserts! (is-positive prescription-id) ERR-INVALID-INPUT)
    (match (map-get? prescriptions { prescription-id: prescription-id })
      rx
        (ok {
          valid: (is-prescription-valid prescription-id),
          expired: (has-prescription-expired prescription-id),
          refills: (get refills-left rx),
          doctor-valid: (is-doctor-active (get doctor rx)),
          patient-valid: (is-patient-active (get patient rx)),
          medication-valid: (is-medication-approved (get medication rx))
        })
      ERR-PRESCRIPTION-NOT-FOUND
    )
  )
)

;; Processes a prescription fill and records the dispensing transaction
(define-public (fill-prescription 
  (prescription-id uint)
  (pharmacist principal)
  (dispensed-quantity uint)
  (fill-notes (string-ascii 200))
)
  (let
    (
      (fill-number (var-get next-fill-id))
    )
    (begin
      (asserts! (is-positive prescription-id) ERR-INVALID-INPUT)
      (asserts! (is-valid-principal pharmacist) ERR-INVALID-INPUT)
      (asserts! (is-positive dispensed-quantity) ERR-INVALID-INPUT)
      (asserts! (is-valid-string-200 fill-notes) ERR-INVALID-INPUT)
      (match (map-get? prescriptions { prescription-id: prescription-id })
        rx
          (begin
            (asserts! (is-pharmacy-active tx-sender) ERR-PHARMACY-NOT-REGISTERED)
            (asserts! (get active rx) ERR-PRESCRIPTION-SUSPENDED)
            (asserts! (< block-height (get expires-at rx)) ERR-PRESCRIPTION-EXPIRED)
            (asserts! (> (get refills-left rx) u0) ERR-INSUFFICIENT-REFILLS)
            (asserts! (<= dispensed-quantity (get quantity rx)) ERR-INVALID-QUANTITY)
            (map-set prescriptions
              { prescription-id: prescription-id }
              (merge rx {
                filled: true,
                pharmacy: (some tx-sender),
                filled-at: (some block-height),
                refills-left: (- (get refills-left rx) u1)
              })
            )
            (map-set fill-history
              { prescription-id: prescription-id, fill-number: fill-number }
              {
                pharmacy: tx-sender,
                timestamp: block-height,
                quantity: dispensed-quantity,
                pharmacist: pharmacist,
                notes: fill-notes
              }
            )
            (var-set next-fill-id (+ fill-number u1))
            (ok fill-number)
          )
        ERR-PRESCRIPTION-NOT-FOUND
      )
    )
  )
)

;; Creates a fraud alert for suspicious prescription activity
(define-public (report-fraud
  (prescription-id uint)
  (alert-type (string-ascii 50))
  (details (string-ascii 200))
)
  (let
    (
      (new-alert-id (var-get next-alert-id))
    )
    (begin
      (asserts! (or (is-pharmacy-active tx-sender) (is-admin)) ERR-UNAUTHORIZED-ACCESS)
      (asserts! (is-positive prescription-id) ERR-INVALID-INPUT)
      (asserts! (is-valid-string-50 alert-type) ERR-INVALID-INPUT)
      (asserts! (is-valid-string-200 details) ERR-INVALID-INPUT)
      (asserts! (is-some (map-get? prescriptions { prescription-id: prescription-id })) ERR-PRESCRIPTION-NOT-FOUND)
      (map-set alerts
        { alert-id: new-alert-id }
        {
          prescription-id: prescription-id,
          category: alert-type,
          description: details,
          reporter: tx-sender,
          timestamp: block-height,
          resolved: false
        }
      )
      (var-set next-alert-id (+ new-alert-id u1))
      (ok new-alert-id)
    )
  )
)

;; Marks a fraud alert as resolved after investigation
(define-public (resolve-alert (alert-id uint))
  (begin
    (asserts! (is-admin) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-positive alert-id) ERR-INVALID-INPUT)
    (match (map-get? alerts { alert-id: alert-id })
      alert-data
        (ok (map-set alerts
          { alert-id: alert-id }
          (merge alert-data { resolved: true })
        ))
      ERR-PRESCRIPTION-NOT-FOUND
    )
  )
)

;; Suspends a prescription to prevent further dispensing
(define-public (suspend-prescription (prescription-id uint))
  (begin
    (asserts! (is-positive prescription-id) ERR-INVALID-INPUT)
    (match (map-get? prescriptions { prescription-id: prescription-id })
      rx
        (begin
          (asserts! (or (is-eq tx-sender (get doctor rx)) (is-admin)) ERR-UNAUTHORIZED-ACCESS)
          (ok (map-set prescriptions
            { prescription-id: prescription-id }
            (merge rx { active: false })
          ))
        )
      ERR-PRESCRIPTION-NOT-FOUND
    )
  )
)

;; Retrieves complete prescription details by ID
(define-read-only (get-prescription (prescription-id uint))
  (begin
    (asserts! (is-positive prescription-id) ERR-INVALID-INPUT)
    (ok (map-get? prescriptions { prescription-id: prescription-id }))
  )
)

;; Retrieves doctor information by principal address
(define-read-only (get-doctor (doctor principal))
  (begin
    (asserts! (is-valid-principal doctor) ERR-INVALID-INPUT)
    (ok (map-get? doctors { doctor-principal: doctor }))
  )
)

;; Retrieves pharmacy information by principal address
(define-read-only (get-pharmacy (pharmacy principal))
  (begin
    (asserts! (is-valid-principal pharmacy) ERR-INVALID-INPUT)
    (ok (map-get? pharmacies { pharmacy-principal: pharmacy }))
  )
)

;; Retrieves patient information by principal address
(define-read-only (get-patient (patient principal))
  (begin
    (asserts! (is-valid-principal patient) ERR-INVALID-INPUT)
    (ok (map-get? patients { patient-principal: patient }))
  )
)

;; Retrieves prescription fill history record
(define-read-only (get-fill-record (prescription-id uint) (fill-number uint))
  (begin
    (asserts! (is-positive prescription-id) ERR-INVALID-INPUT)
    (asserts! (is-positive fill-number) ERR-INVALID-INPUT)
    (ok (map-get? fill-history { prescription-id: prescription-id, fill-number: fill-number }))
  )
)

;; Retrieves fraud alert details by alert ID
(define-read-only (get-alert (alert-id uint))
  (begin
    (asserts! (is-positive alert-id) ERR-INVALID-INPUT)
    (ok (map-get? alerts { alert-id: alert-id }))
  )
)

;; Retrieves medication formulary information
(define-read-only (get-medication (medication (string-ascii 100)))
  (begin
    (asserts! (is-valid-string-100 medication) ERR-INVALID-INPUT)
    (ok (map-get? medications { medication-name: medication }))
  )
)

;; Updates the system administrator principal address
(define-public (set-admin (new-admin principal))
  (begin
    (asserts! (is-owner) ERR-UNAUTHORIZED-ACCESS)
    (asserts! (is-valid-principal new-admin) ERR-INVALID-INPUT)
    (ok (var-set admin-principal new-admin))
  )
)

;; Retrieves system metadata including owner and counters
(define-read-only (get-metadata)
  (ok {
    owner: (var-get owner-principal),
    admin: (var-get admin-principal),
    next-prescription: (var-get next-prescription-id),
    next-alert: (var-get next-alert-id),
    next-fill: (var-get next-fill-id)
  })
)