# Healthcare Prescription Tracking System

## Overview

A decentralized smart contract built on the Stacks blockchain for secure prescription management and tracking. This system enables healthcare providers to issue prescriptions, pharmacies to dispense medications, and administrators to monitor the entire prescription lifecycle with built-in fraud detection capabilities.

## Features

- Secure prescription issuance and management
- Licensed doctor and pharmacy registry
- Patient record management with allergy tracking
- Approved medication formulary
- Prescription fill history tracking
- Fraud alert system for suspicious activities
- Role-based access control
- Prescription expiration and refill management
- Audit trail for all transactions

## Core Components

### User Roles

**Contract Owner**
- Full system administrative access
- Can designate administrators
- Highest level of authority

**Administrator**
- Register doctors, pharmacies, and patients
- Add medications to formulary
- Deactivate users
- Resolve fraud alerts
- Suspend prescriptions

**Doctor**
- Create prescriptions for registered patients
- Suspend their own prescriptions
- Must be registered and active

**Pharmacy**
- Fill valid prescriptions
- Report fraud alerts
- Must be registered and active

**Patient**
- Prescription recipients
- Must be registered with medical information

## Data Structures

### Prescriptions
Contains medication details, patient information, refill counts, expiration dates, and fill status.

### Doctors
Stores doctor credentials including name, license number, specialty, and active status.

### Pharmacies
Maintains pharmacy information including name, license, location, and active status.

### Patients
Records patient data including name, birth date, insurance, allergies, and active status.

### Medications
Approved drug formulary with generic names, drug class, authorization requirements, maximum dosage, and controlled substance status.

### Fill History
Complete record of prescription fills including pharmacy, pharmacist, quantity dispensed, and timestamps.

### Alerts
Fraud detection system tracking suspicious activities with resolution status.

## Key Functions

### Administrative Functions

**add-doctor**
Register a new doctor with credentials and specialty.

**deactivate-doctor**
Revoke a doctor's prescription privileges.

**add-pharmacy**
Register a new pharmacy with license and location.

**deactivate-pharmacy**
Revoke a pharmacy's dispensing privileges.

**add-patient**
Register a new patient with medical information.

**add-medication**
Add a medication to the approved formulary.

**set-admin**
Update the system administrator principal.

**resolve-alert**
Mark a fraud alert as resolved after investigation.

### Doctor Functions

**create-prescription**
Issue a new prescription with medication details, dosage, quantity, refills, and expiration.

**suspend-prescription**
Deactivate a prescription to prevent further fills.

### Pharmacy Functions

**fill-prescription**
Process a prescription fill and record the transaction.

**report-fraud**
Create an alert for suspicious prescription activity.

### Read-Only Functions

**check-prescription**
Verify prescription validity and status.

**get-prescription**
Retrieve complete prescription details.

**get-doctor**
Retrieve doctor information.

**get-pharmacy**
Retrieve pharmacy information.

**get-patient**
Retrieve patient information.

**get-medication**
Retrieve medication formulary details.

**get-fill-record**
Retrieve prescription fill history.

**get-alert**
Retrieve fraud alert details.

**get-metadata**
Retrieve system metadata including counters.

## Error Codes

- u1001: Unauthorized access
- u1002: Prescription not found
- u1003: Prescription expired
- u1004: Prescription already filled
- u1005: Invalid doctor
- u1006: Invalid pharmacy
- u1007: Insufficient refills
- u1008: Invalid patient
- u1009: Prescription already exists
- u1010: Invalid dosage
- u1011: Invalid quantity
- u1012: Doctor not registered
- u1013: Pharmacy not registered
- u1014: Patient not registered
- u1015: Invalid medication
- u1016: Prescription suspended
- u1017: Invalid input

## Security Features

- Principal validation to prevent zero-address transactions
- String length validation for all text inputs
- Active status checks for all user types
- Medication approval verification
- Expiration date enforcement
- Refill count tracking
- Prescription suspension capability
- Fraud alert system
- Role-based access control
- Complete audit trail

## Workflow Example

1. Administrator registers doctors, pharmacies, and patients
2. Administrator adds medications to approved formulary
3. Doctor creates prescription for registered patient
4. Pharmacy verifies prescription validity
5. Pharmacy fills prescription and records transaction
6. System tracks fill history and decrements refills
7. Pharmacy or administrator can report suspicious activity
8. Administrator investigates and resolves alerts

## Limitations

- String fields have maximum lengths (50-200 characters)
- Prescriptions expire based on block height
- Refills must be specified at prescription creation
- Medications must be pre-approved in formulary
- Users must be registered before participating
- No modification of existing prescriptions (only suspension)

## Best Practices

- Always verify prescription validity before filling
- Register all users before system usage
- Maintain accurate medication formulary
- Monitor fraud alerts regularly
- Keep doctor and pharmacy registrations current
- Document all suspicious activities
- Use appropriate expiration periods for prescriptions
- Verify patient allergies against prescribed medications