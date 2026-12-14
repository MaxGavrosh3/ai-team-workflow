# AI Team Workflow

### Security-first orchestration for human-supervised AI development teams

**Self-hosted · Human-controlled · Auditable · Security by design**

[English](#overview) | [Русский](#русская-версия)

![Status](https://img.shields.io/badge/status-experimental-orange)
![Language](https://img.shields.io/badge/language-Python-blue)
![Security](https://img.shields.io/badge/security-by_design-blue)
![Deployment](https://img.shields.io/badge/deployment-self--hosted-green)

## Overview

AI Team Workflow (WF-01) is an experimental orchestration framework designed to coordinate multiple AI systems as a professional development team.

Instead of allowing a single AI agent to plan, develop, test and approve its own work, the framework separates responsibilities and introduces deterministic controls, independent verification and explicit human authorization.

The project is designed as an independent, domain-agnostic platform for secure, scalable and human-supervised AI collaboration across software development, research and business automation.

**AI models are replaceable workers. The workflow, knowledge, policies and quality controls belong to the system owner.**

## Architecture

```mermaid
flowchart TD
    O[Human Owner] --> A[ChatGPT - Product Analyst]
    A --> G[GitHub and Kanban]
    G <--> H[Workflow Controller]
    O -->|Signed Policy| H
    H --> S[Claude - Specification]
    S --> D[Codex - Development]
    D --> T[Independent Tests]
    T --> R[Claude - Technical Review]
    R --> P[Product Acceptance]
    P --> O
    H --> N[Telegram Notifications]
```

The diagram represents the intended end-to-end workflow.

## Core principles

- **Security by design** — security controls are part of the architecture.
- **Zero Trust approach** — model outputs and actions are treated as untrusted input.
- **Human in the Loop** — critical decisions remain under human control.
- **Model independence** — additional AI providers and local models can be integrated through adapters.
- **Deterministic orchestration** — routine workflow operations should not consume AI tokens.
- **Independent verification** — development, testing and review are separated.
- **Self-hosted infrastructure** — the owner controls the execution environment.

## Security architecture

Credential exposure is one of the key risks in AI-assisted development.

WF-01 aims to reduce this risk through operating-system isolation and deterministic security controls rather than relying solely on model instructions.

| Threat | Protection mechanism |
|---|---|
| Credential exposure | Isolated authentication environment |
| Unauthorized file access | Dedicated identities and restricted workspaces |
| Unauthorized network access | Network restrictions |
| Unauthorized code changes | Signed owner policies and allowed paths |
| Malformed AI responses | Strict response validation |
| Uncontrolled agent loops | Execution and concurrency limits |
| Unreliable development results | Independent tests and technical review |
| Unauthorized deployment | Separate human authorization |

These mechanisms are under development and testing. They do not constitute a guarantee against credential theft, prompt injection, supply-chain compromise or a compromised host.

## AI team

| Role | Initial implementation |
|---|---|
| Product owner | Human |
| Product analyst | ChatGPT |
| Technical architect | Claude |
| Developer | Codex |
| Test runner | Independent automated tests |
| Technical reviewer | Claude, separate review session |
| Product acceptance | ChatGPT and human owner |
| Orchestration | Deterministic workflow controller |

## Integrations

- GitHub
- Kanban task management
- Telegram notifications
- Claude Code
- OpenAI Codex
- ChatGPT
- Linux isolation mechanisms
- Docker-based testing

## Development status

**Experimental / Pre-alpha**

The implementation is currently being developed and tested in a private environment.

- [x] Workflow architecture
- [x] GitHub task intake and acknowledgement
- [x] Kanban integration
- [x] Signed authorization policies
- [x] Initial isolation checks
- [x] Telegram notifications
- [x] Automated specification generation
- [x] Structured response validation and offline regression tests
- [ ] Repeated-run Codex credential protection verification
- [ ] Full live end-to-end workflow acceptance
- [ ] Independent security audit
- [ ] Public source release
- [ ] Installation documentation
- [ ] Two-way Telegram control
- [ ] Additional AI providers and local models

The complete live workflow has not yet been validated. Hard per-session token caps have not been established.

## Roadmap

### Phase 1 — Secure development workflow

Complete the controlled development, testing, independent review and acceptance pipeline.

### Phase 2 — Public release

Prepare a standalone source distribution, reproducible tests, installation instructions and a documented threat model.

### Phase 3 — Telegram control center

Introduce authenticated task submission, status monitoring, execution control and approval workflows through Telegram.

### Phase 4 — Model-independent platform

Extend the framework to additional eligible AI providers, local models and specialized professional skills.

## Getting started

A public executable release is not available yet.

This repository currently serves as the public home of the project, its architecture and development roadmap.

## Contributing

Architecture discussions, security recommendations, integration ideas and feedback are welcome through GitHub Issues.

Please do not publish credentials, OAuth tokens, private logs, personal information or sensitive vulnerability details.

## License

An open-source release is planned. The software license will be selected after reviewing redistribution rights and third-party components.

## Disclaimer

AI Team Workflow is an independent project and is not affiliated with OpenAI, Anthropic, GitHub or Telegram.

Users must provide their own authorized access to external AI services and comply with applicable provider terms.

---

