# AI-PS01: AI-Powered Scam, Phishing & Digital Fraud Detection System

Typed from the event's document, kept as received: [AI-PS01.png](problem_statement/AI-PS01.png).

**Participant guidance:** Build a functional minimum viable prototype (MVP) within 24 hours. Core features define the minimum expected scope. Advanced features are stretch goals; teams are not expected to build an enterprise-grade product.

**General note:** Free/open-source tools, public datasets and simulated integrations may be used. Clearly disclose mock data, simulated services and limitations during the final demo.

**Difficulty Level:** Medium

## Problem Statement

Develop an AI-powered application that analyzes suspicious messages, emails and URLs to help users identify scams, phishing attempts, fake payment requests and impersonation.

## Objective

Develop a functional, demonstrable solution addressing the stated challenge.

## Expected Features

- Classify SMS/email/URLs as Safe, Suspicious or Potentially Fraudulent
- identify suspicious phrases and URL indicators
- generate an explainable risk score
- keep analysis history
- show results in a dashboard.

## Additional Advanced Features (Stretch Goals)

- Combine text indicators and URL/domain features into an explainable risk assessment
- add an admin feedback option to mark predictions correct/incorrect
- evaluate false positives and false negatives on labelled examples.

## Technical Expectations

- Use NLP or text classification, URL parsing and rule-based or ML features. Evaluate with precision, recall, F1-score and a confusion matrix.

## Suggested Datasets / Resources

Public phishing URL datasets, SMS spam datasets and a small labelled set of safe/scam examples. Free/open-source resources are sufficient.

## Expected Deliverable

A working prototype that analyzes text or URLs, returns a risk category with reasons, and demonstrates evaluation on sample cases.

**24-Hour Scope Guidance:** Core MVP: text or URL analysis, three-way classification, explanation and history. Advanced features are stretch goals.
