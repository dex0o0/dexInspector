use super::format_finding;
    use dex_inspector::model::{Finding, FindingSeverity};

    #[test]
    fn formats_finding_code_severity_evidence_and_recommendation() {
        let finding = Finding {
            code: "DNS001".into(),
            severity: FindingSeverity::Info,
            title: "No nameserver entries were observed".into(),
            summary: "The resolver source contains no nameserver entries.".into(),
            evidence: vec!["Collected nameserver entries: 0".into()],
            recommendation: "Review the active resolver manager.".into(),
        };

        let rendered = format_finding(&finding);

        assert!(rendered.contains("[INFO] DNS001"));
        assert!(rendered.contains("No nameserver entries were observed"));
        assert!(rendered.contains("Collected nameserver entries: 0"));
        assert!(rendered.contains("Review the active resolver manager."));
    }
