//! Validates that deployment manifests agree with the code they deploy.
//! (No helm/docker required: we render the configmap with the chart's default values.)

use std::fs;
use traffic_gateway::config::GatewayConfig;

#[test]
fn helm_configmap_renders_to_a_valid_gateway_config() {
    let cm = fs::read_to_string("deploy/k8s/fingate-helm/templates/configmap.yaml").unwrap();
    let start = cm.find("fingate.toml: |").expect("fingate.toml key") + "fingate.toml: |".len();
    let toml_block: String = cm[start..]
        .lines()
        .skip(1)
        .map(|l| l.strip_prefix("    ").unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n");

    // Defaults from values.yaml.
    let rendered = toml_block
        .replace("{{ .Values.config.maxConnections }}", "10000")
        .replace("{{ .Values.service.adminPort }}", "8080")
        .replace("{{ .Values.service.fixPort }}", "9898")
        .replace("{{ .Values.config.backends | toJson }}", r#"["127.0.0.1:9001"]"#)
        .replace("{{ .Values.config.strategy }}", "round_robin")
        .replace("{{ .Values.config.connectTimeoutMs }}", "1000");
    assert!(!rendered.contains("{{"), "unrendered template left:\n{}", rendered);

    let cfg: GatewayConfig = toml::from_str(&rendered).expect("configmap must parse as GatewayConfig");
    assert_eq!(cfg.global.admin_listen, "0.0.0.0:8080");
    assert_eq!(cfg.listeners.len(), 1);
    assert_eq!(cfg.listeners[0].listen, "0.0.0.0:9898");
}

#[test]
fn dockerfile_builds_and_runs_the_gateway_binary() {
    let d = fs::read_to_string("deploy/Dockerfile.gateway").unwrap();
    assert!(d.contains("--bin traffic_gateway"));
    assert!(d.contains("target/release/traffic_gateway /usr/local/bin/fingate"));
    assert!(d.contains("127.0.0.1:8080/healthz"));
    assert!(!d.contains("--config"), "gateway takes the config path positionally");
}

#[test]
fn no_admin_secret_committed_in_chart_values() {
    let v = fs::read_to_string("deploy/k8s/fingate-helm/values.yaml").unwrap();
    assert!(v.contains("value: \"\""));
}
