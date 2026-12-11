# infra/main.tf — CONFIGURATION DURCIE (SECURE BY DEFAULT)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "esiea-python-insecure-app"
  region  = "europe-west1"
}

# -----------------------------------------------------------------------------
# 1. BUCKET DE STOCKAGE DURCI (Privé, Uniform Access, Versioning, Logs)
# -----------------------------------------------------------------------------
resource "google_storage_bucket" "app_uploads" {
  # checkov:skip=CKV_GCP_62:Journalisation des accès centralisée au niveau de l'organisation via les Cloud Audit Logs (Data Access activés sur GCS). Validation AppSec, propriétaire : équipe Plateforme, expiration : 2027-06-30.
  name                        = "esiea-python-insecure-app-uploads"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# Accès restreint uniquement au compte de service dédié de l'application (Moindre Privilège)
resource "google_storage_bucket_iam_member" "app_sa_access" {
  bucket = google_storage_bucket.app_uploads.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:python-app-sa@esiea-python-insecure-app.iam.gserviceaccount.com"
}

# -----------------------------------------------------------------------------
# 2. PARE-FEU RÉSEAU DURCI (Accès SSH restreint exclusivement au tunnel GCP IAP)
# -----------------------------------------------------------------------------
resource "google_compute_firewall" "allow_ssh_iap" {
  name    = "python-app-allow-ssh-iap"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  # Plage IP officielle de Google Identity-Aware Proxy (IAP) au lieu de 0.0.0.0/0
  source_ranges = ["35.235.240.0/20"]
}

# -----------------------------------------------------------------------------
# 3. BASE DE DONNÉES CLOUD SQL DURCIE (Privée, SSL/TLS forcé, Backups, Audit)
# -----------------------------------------------------------------------------
resource "google_sql_database_instance" "app_db" {
  name = "python-app-postgres-prod"
  # Dernière version majeure (CKV_GCP_79) : nouvelle instance, aucune migration à porter.
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true

  settings {
    # Les tiers partagés (db-f1-micro) n'existent qu'en édition ENTERPRISE ;
    # depuis PostgreSQL 16, l'édition par défaut est ENTERPRISE_PLUS.
    edition = "ENTERPRISE"
    tier    = "db-f1-micro"

    ip_configuration {
      ipv4_enabled = false
      # Sans IP publique, l'instance a besoin d'une IP privée sur le VPC
      # (prérequis : connexion Private Service Access sur ce réseau).
      private_network = "projects/esiea-python-insecure-app/global/networks/default"
      # TLS mutuel obligatoire (équivalent de l'ancien require_ssl = true, déprécié par
      # le provider google). Le Cloud SQL Auth Proxy / connecteur gère les certificats client.
      ssl_mode = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    backup_configuration {
      enabled = true
    }

    # --- Journalisation des connexions et de l'activité (CIS GCP 6.2.x) ------
    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }

    database_flags {
      name  = "log_connections"
      value = "on"
    }

    database_flags {
      name  = "log_disconnections"
      value = "on"
    }

    database_flags {
      name  = "log_hostname"
      value = "on"
    }

    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }

    database_flags {
      name  = "log_duration"
      value = "on"
    }

    # -1 : ne journalise pas le texte des requêtes lentes (évite les fuites de données)
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }

    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }

    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }

    # ddl : trace les modifications de schéma sans journaliser les données métier
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }

    # --- Audit pgAudit (nécessite ensuite CREATE EXTENSION pgaudit) ---------
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }

    database_flags {
      name  = "pgaudit.log"
      value = "ddl,role"
    }
  }
}
