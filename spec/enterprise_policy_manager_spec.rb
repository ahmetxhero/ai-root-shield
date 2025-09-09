# frozen_string_literal: true

require "spec_helper"
require "ai_root_shield/enterprise_policy_manager"

RSpec.describe AiRootShield::EnterprisePolicyManager do
  let(:manager) { described_class.new }
  let(:custom_policy) do
    {
      "version" => "1.0",
      "minimum_security_level" => 80,
      "compliance_rules" => {
        "device_requirements" => {
          "allow_rooted_devices" => false,
          "allow_jailbroken_devices" => false
        }
      }
    }
  end
  let(:clean_scan_result) do
    {
      risk_score: 10,
      factors: [],
      device_id: "test_device_001"
    }
  end
  let(:compromised_scan_result) do
    {
      risk_score: 85,
      factors: ["ROOT_DETECTED", "EMULATOR_DETECTED", "FRIDA_DETECTED"],
      device_id: "test_device_002",
      rasp_status: { events_detected: 3 }
    }
  end

  describe "#initialize" do
    it "creates manager with default policy" do
      expect(manager).to be_instance_of(described_class)
      expect(manager.policy_configuration["version"]).to eq("1.0")
    end

    it "accepts custom policy hash" do
      custom_manager = described_class.new(custom_policy)
      expect(custom_manager.policy_configuration["minimum_security_level"]).to eq(80)
    end

    it "loads policy from file path" do
      # Create temporary policy file
      policy_file = "/tmp/test_policy.json"
      File.write(policy_file, JSON.pretty_generate(custom_policy))
      
      file_manager = described_class.new(policy_file)
      expect(file_manager.policy_configuration["minimum_security_level"]).to eq(80)
      
      # Cleanup
      File.delete(policy_file) if File.exist?(policy_file)
    end
  end

  describe "#validate_compliance" do
    it "validates clean device as compliant" do
      result = manager.validate_compliance(clean_scan_result)
      
      expect(result[:compliant]).to be true
      expect(result[:violations]).to be_empty
      expect(result[:risk_assessment][:level]).to eq("low")
    end

    it "detects violations in compromised device" do
      result = manager.validate_compliance(compromised_scan_result)
      
      expect(result[:compliant]).to be false
      expect(result[:violations]).not_to be_empty
      expect(result[:risk_assessment][:level]).to eq("critical")
    end

    it "includes policy version in result" do
      result = manager.validate_compliance(clean_scan_result)
      expect(result[:policy_version]).to eq("1.0")
    end

    it "includes validation timestamp" do
      result = manager.validate_compliance(clean_scan_result)
      expect(result[:validation_timestamp]).to be_a(Numeric)
    end
  end

  describe "#meets_minimum_security_level?" do
    it "returns true for devices meeting minimum level" do
      expect(manager.meets_minimum_security_level?(10)).to be true  # 90% security
    end

    it "returns false for devices below minimum level" do
      expect(manager.meets_minimum_security_level?(50)).to be false  # 50% security
    end
  end

  describe "device requirements validation" do
    let(:rooted_scan_result) do
      {
        risk_score: 60,
        factors: ["ROOT_DETECTED", "SU_BINARY_FOUND"],
        device_id: "rooted_device"
      }
    end

    it "detects rooted device violations" do
      result = manager.validate_compliance(rooted_scan_result)
      
      violation = result[:violations].find { |v| v[:type] == "device_rooted" }
      expect(violation).not_to be_nil
      expect(violation[:severity]).to eq("critical")
    end

    it "allows rooted devices when policy permits" do
      permissive_policy = custom_policy.dup
      permissive_policy["compliance_rules"]["device_requirements"]["allow_rooted_devices"] = true
      
      permissive_manager = described_class.new(permissive_policy)
      result = permissive_manager.validate_compliance(rooted_scan_result)
      
      violation = result[:violations].find { |v| v[:type] == "device_rooted" }
      expect(violation).to be_nil
    end
  end

  describe "network security validation" do
    let(:vpn_scan_result) do
    {
      risk_score: 30,
      factors: ["NETWORK_VPN_SERVICE_DETECTED"],
      device_id: "vpn_device"
    }
  end

    it "detects VPN usage violations" do
      # Use a policy that disallows VPN
      strict_policy = {
        "compliance_rules" => {
          "network_security" => {
            "allow_vpn" => false
          }
        }
      }
      strict_manager = described_class.new(strict_policy)
      
      result = strict_manager.validate_compliance(vpn_scan_result)
      
      violation = result[:violations].find { |v| v[:type] == "vpn_detected" }
      expect(violation).not_to be_nil
      expect(violation[:severity]).to eq("warning")
    end
  end

  describe "runtime protection validation" do
    let(:debugging_scan_result) do
      {
        risk_score: 40,
        factors: ["DEBUGGING_DETECTED"],
        device_id: "debug_device",
        rasp_status: { events_detected: 5 }
      }
    end

    it "detects runtime debugging violations" do
      result = manager.validate_compliance(debugging_scan_result)
      
      violation = result[:violations].find { |v| v[:type] == "debugging_detected" }
      expect(violation).not_to be_nil
      expect(violation[:severity]).to eq("critical")
    end
  end

  describe "risk threshold assessment" do
    it "categorizes low risk correctly" do
      low_risk_result = { risk_score: 15, factors: [], device_id: "low_risk" }
      result = manager.validate_compliance(low_risk_result)
      
      expect(result[:risk_assessment][:level]).to eq("low")
      expect(result[:risk_assessment][:threshold_exceeded]).to be false
    end

    it "categorizes high risk correctly" do
      high_risk_result = { risk_score: 75, factors: [], device_id: "high_risk" }
      result = manager.validate_compliance(high_risk_result)
      
      expect(result[:risk_assessment][:level]).to eq("critical")
      expect(result[:risk_assessment][:threshold_exceeded]).to be true
    end

    it "adds violations for critical risk" do
      critical_risk_result = { risk_score: 95, factors: [], device_id: "critical_risk" }
      result = manager.validate_compliance(critical_risk_result)
      
      violation = result[:violations].find { |v| v[:type] == "critical_risk" }
      expect(violation).not_to be_nil
      expect(violation[:severity]).to eq("critical")
    end
  end

  describe "#update_policy" do
    it "updates policy configuration" do
      new_policy = { "minimum_security_level" => 90 }
      manager.update_policy(new_policy)
      
      expect(manager.policy_configuration["minimum_security_level"]).to eq(90)
    end

    it "clears compliance cache on update" do
      # Perform compliance check to populate cache
      manager.validate_compliance(clean_scan_result)
      
      # Update policy
      manager.update_policy({ "minimum_security_level" => 90 })
      
      # Cache should be cleared (we can't directly test this, but ensure no errors)
      expect { manager.validate_compliance(clean_scan_result) }.not_to raise_error
    end
  end

  describe "#export_policy and #import_policy" do
    it "exports policy as JSON" do
      json_policy = manager.export_policy
      
      expect(json_policy).to be_a(String)
      parsed_policy = JSON.parse(json_policy)
      expect(parsed_policy["version"]).to eq("1.0")
    end

    it "imports policy from JSON" do
      json_policy = JSON.pretty_generate(custom_policy)
      manager.import_policy(json_policy)
      
      expect(manager.policy_configuration["minimum_security_level"]).to eq(80)
    end
  end

  describe "#policy_statistics" do
    before do
      manager.validate_compliance(clean_scan_result)
      manager.validate_compliance(compromised_scan_result)
    end

    it "returns policy usage statistics" do
      stats = manager.policy_statistics
      
      expect(stats).to have_key(:policy_version)
      expect(stats).to have_key(:total_violations)
      expect(stats).to have_key(:violation_types)
      expect(stats).to have_key(:compliance_checks)
      expect(stats).to have_key(:audit_log_entries)
      
      expect(stats[:total_violations]).to be > 0
      expect(stats[:compliance_checks]).to be > 0
    end
  end

  describe "#compliance_violations" do
    it "returns list of violations" do
      manager.validate_compliance(compromised_scan_result)
      
      violations = manager.compliance_violations
      expect(violations).to be_an(Array)
      expect(violations).not_to be_empty
      
      violation = violations.first
      expect(violation).to have_key(:type)
      expect(violation).to have_key(:severity)
      expect(violation).to have_key(:message)
      expect(violation).to have_key(:timestamp)
    end
  end

  describe "#audit_logs" do
    it "creates audit logs for compliance checks" do
      manager.validate_compliance(clean_scan_result)
      
      logs = manager.audit_logs
      expect(logs).to be_an(Array)
      expect(logs).not_to be_empty
      
      log_entry = logs.find { |log| log[:event] == "compliance_check" }
      expect(log_entry).not_to be_nil
      expect(log_entry[:details][:device_id]).to eq("test_device_001")
    end
  end

  describe "error handling" do
    it "handles invalid policy file gracefully" do
      expect {
        described_class.new("/nonexistent/policy.json")
      }.to raise_error(ArgumentError, /Policy file not found/)
    end

    it "handles invalid JSON gracefully" do
      invalid_json_file = "/tmp/invalid_policy.json"
      File.write(invalid_json_file, "{ invalid json }")
      
      expect {
        described_class.new(invalid_json_file)
      }.to raise_error(ArgumentError, /Invalid JSON/)
      
      File.delete(invalid_json_file) if File.exist?(invalid_json_file)
    end

    it "handles invalid policy source type" do
      expect {
        described_class.new(123)
      }.to raise_error(ArgumentError, /Invalid policy source type/)
    end
  end

  describe "integration scenarios" do
    it "handles comprehensive policy validation" do
      comprehensive_scan = {
        risk_score: 75,
        factors: [
          "ROOT_DETECTED", "EMULATOR_DETECTED", "FRIDA_DETECTED",
          "NETWORK_VPN_SERVICE_DETECTED", "NETWORK_TOR_EXIT_NODE_DETECTED"
        ],
        device_id: "comprehensive_test",
        rasp_status: { events_detected: 8 }
      }
      
      result = manager.validate_compliance(comprehensive_scan)
      
      expect(result[:compliant]).to be false
      expect(result[:violations].size).to be >= 3
      expect(result[:risk_assessment][:level]).to eq("critical")
    end

    it "supports policy inheritance and merging" do
      base_policy = manager.policy_configuration
      custom_override = {
        "compliance_rules" => {
          "device_requirements" => {
            "allow_emulators" => true
          }
        }
      }
      
      manager.update_policy(custom_override)
      updated_policy = manager.policy_configuration
      
      # Should merge with base policy
      expect(updated_policy["version"]).to eq(base_policy["version"])
      expect(updated_policy["compliance_rules"]["device_requirements"]["allow_emulators"]).to be true
      expect(updated_policy["compliance_rules"]["device_requirements"]["allow_rooted_devices"]).to eq(base_policy["compliance_rules"]["device_requirements"]["allow_rooted_devices"])
    end
  end
end
