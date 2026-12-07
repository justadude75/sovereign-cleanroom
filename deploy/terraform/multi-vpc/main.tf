# Multi-VPC Cross-Organization Consortium Topology (AWS / GCP / Azure Portable Pattern)
# Provisions isolated per-organization custodian subnets + strict mTLS/OTLP ingress rules.
# Each organization deploys this module inside ITS OWN cloud account & runs
# `sovereign-mesh ceremony join` — ZERO shared bootstrap disk or shared root CA.

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 5.0"
    }
  }
}

variable "org_name" {
  description = "Independent custodian organization name (e.g. bank-us, bank-ch, bank-jp)"
  type        = string
}

variable "jurisdiction" {
  description = "Regulatory jurisdiction tag (e.g. US-OCC, CH-FINMA, JP-FSA)"
  type        = string
  default     = "US-OCC"
}

variable "vpc_cidr" {
  description = "Isolated VPC CIDR for this organization's custodian & edge nodes"
  type        = string
  default     = "10.42.0.0/16"
}

variable "peer_consortium_cidrs" {
  description = "Allowed peer organization CIDR blocks for Hybrid PQ mTLS & Cross-CA Ceremony"
  type        = list(string)
  default     = ["10.43.0.0/16", "10.44.0.0/16"]
}

resource "aws_vpc" "sovereign_org" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags = {
    Name         = "sovereign-cleanroom-${var.org_name}"
    Jurisdiction = var.jurisdiction
    ManagedBy    = "terraform"
  }
}

resource "aws_security_group" "custodian_mtls" {
  name        = "smesh-custodian-${var.org_name}"
  description = "Strict Hybrid PQ mTLS + OTLP Firewall ingress for Sovereign Clean Room"
  vpc_id      = aws_vpc.sovereign_org.id

  # Hybrid PQ mTLS Gateway & Custodian RPCs from peer consortium VPCs ONLY
  ingress {
    description = "Hybrid PQ mTLS inter-consortium RPC"
    from_port   = 28400
    to_port     = 28950
    protocol    = "tcp"
    cidr_blocks = var.peer_consortium_cidrs
  }

  # Internal VPC OTLP gRPC (:4317) & OTLP HTTP (:4318) Confidential Telemetry Firewall
  ingress {
    description = "Internal VPC OTLP gRPC + HTTP Confidential Firewall"
    from_port   = 4317
    to_port     = 4318
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }

  egress {
    description = "Outbound HTTPS/mTLS to peer custodians and upstream zero-PII OTLP collector"
    from_port   = 443
    to_port     = 28950
    protocol    = "tcp"
    cidr_blocks = concat([var.vpc_cidr], var.peer_consortium_cidrs)
  }

  tags = {
    Name         = "smesh-custodian-sg-${var.org_name}"
    Jurisdiction = var.jurisdiction
  }
}

output "vpc_id" {
  value = aws_vpc.sovereign_org.id
}

output "custodian_security_group_id" {
  value = aws_security_group.custodian_mtls.id
}

output "next_step_ceremony_join" {
  value = "Run inside this VPC: sovereign-mesh ceremony join --endpoint https://<rendezvous>:28900 --invite-token <TOKEN> --party-id <1..3> --org-name ${var.org_name} --jurisdiction ${var.jurisdiction} --dir /var/lib/sovereign-mesh"
}
