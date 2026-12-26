# SHADOW Frontend

**Project:** SHADOW – Security Assessment Platform  
**Location:** `D:\SHADOW\frontend`  
**Status:** Phase 11 – Testing, Security Hardening & Optimization (Complete)  
**URL:** `http://127.0.0.1:5173`

## Overview

React frontend for the SHADOW Security Assessment Platform.

## Pages

- **Login** – User authentication
- **Register** – User registration
- **Dashboard** – Overview with stats and quick actions
- **Targets** – Target management
- **Assessments** – Assessment creation and tracking
- **Assessment Detail** – Detailed assessment view
- **Vulnerabilities** – Vulnerability management
- **Vulnerability Detail** – Detailed vulnerability view
- **Reconnaissance** – Recon scan management
- **Reconnaissance Detail** – Detailed recon results
- **Project Review** – Project ZIP upload and review
- **Project Review Detail** – Project review results
- **AI Assistant** – AI-powered security assistant
- **Reports** – Report generation and management
- **Report Detail** – Report details and download
- **Analytics** – Analytics dashboard with charts
- **Profile** – User profile management
- **Settings** – User settings

## Setup

### Prerequisites

- Node.js LTS or higher
- npm (comes with Node.js)

### Installation

```powershell
cd D:\SHADOW\frontend
npm install
```

### Configuration

Copy `.env.example` to `.env` and configure:

```powershell
copy .env.example .env
```

Edit `.env` and set:
- `VITE_API_BASE_URL=http://127.0.0.1:8000`

### Development

```powershell
cd D:\SHADOW\frontend
npm run dev
```

The frontend starts at `http://127.0.0.1:5173`.

### Production Build

```powershell
cd D:\SHADOW\frontend
npm run build
```

Build output goes to `dist/` directory.

## Features

- **Authentication:** Login, registration, JWT authentication
- **Role-Based Access:** Admin, analyst, user roles
- **Target Management:** Register and manage assessment targets
- **Assessments:** Create and track security assessments
- **Vulnerability Management:** View and manage findings
- **Reconnaissance:** DNS, SSL, HTTP header analysis
- **Project Review:** Project ZIP upload and review
- **AI Assistant:** AI-powered security assistant (optional)
- **Reports:** Generate PDF, HTML, CSV, JSON reports
- **Analytics:** Severity distribution, trends, comparison, remediation progress

## Security

- JWT-based authentication
- Passwords hashed with Argon2
- Role-based access control
- Resource ownership enforcement
- No credentials stored in frontend

## Browser Support

- Chrome, Edge, Firefox, Safari (latest versions)
- Responsive design for desktop and mobile
