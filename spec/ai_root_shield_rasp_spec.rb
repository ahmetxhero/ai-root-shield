# frozen_string_literal: true

require "spec_helper"

RSpec.describe "AiRootShield RASP Integration" do
  after(:each) do
    AiRootShield.stop_rasp_protection
  end

  describe ".start_rasp_protection" do
    it "starts RASP protection with default config" do
      rasp = AiRootShield.start_rasp_protection
      
      expect(rasp).to be_instance_of(AiRootShield::RaspProtection)
      expect(AiRootShield.rasp_active?).to be true
    end

    it "starts RASP protection with custom config" do
      config = {
        enable_anti_debug: false,
        enable_anti_tamper: true,
        protection_interval: 0.5
      }
      
      rasp = AiRootShield.start_rasp_protection(config)
      status = rasp.protection_status
      
      expect(status[:anti_debug_enabled]).to be false
      expect(status[:anti_tamper_enabled]).to be true
    end
  end

  describe ".stop_rasp_protection" do
    it "stops RASP protection" do
      AiRootShield.start_rasp_protection
      expect(AiRootShield.rasp_active?).to be true
      
      AiRootShield.stop_rasp_protection
      expect(AiRootShield.rasp_active?).to be false
    end
  end

  describe ".rasp_protection" do
    it "returns nil when no protection is active" do
      expect(AiRootShield.rasp_protection).to be_nil
    end

    it "returns RASP instance when protection is active" do
      AiRootShield.start_rasp_protection
      expect(AiRootShield.rasp_protection).to be_instance_of(AiRootShield::RaspProtection)
    end
  end

  describe ".rasp_active?" do
    it "returns false when no protection is active" do
      expect(AiRootShield.rasp_active?).to be false
    end

    it "returns true when protection is active" do
      AiRootShield.start_rasp_protection
      expect(AiRootShield.rasp_active?).to be true
    end
  end

  describe "RASP event handling" do
    it "handles RASP events with callbacks" do
      events_received = []
      
      rasp = AiRootShield.start_rasp_protection(
        enable_real_time_alerts: true,
        protection_interval: 0.05,
        critical_functions: [{ method: "test_method", hash: "test_hash" }]
      )
      
      rasp.on_rasp_event do |event|
        events_received << event
      end
      
      # Allow time for protection start event and monitoring cycles
      sleep(0.3)
      
      # Should have at least the protection_started event
      expect(events_received.size).to be >= 1
      expect(events_received.first).to have_key(:type)
      expect(events_received.first).to have_key(:timestamp)
    end
  end

  describe "integration with device scanning" do
    let(:clean_device_path) { "examples/device_logs/clean_device.json" }

    it "can run device scan while RASP protection is active" do
      AiRootShield.start_rasp_protection(enable_real_time_alerts: false)
      
      result = AiRootShield.scan_device(clean_device_path)
      
      expect(result).to have_key(:risk_score)
      expect(result).to have_key(:version)
      expect(AiRootShield.rasp_active?).to be true
    end
  end
end
