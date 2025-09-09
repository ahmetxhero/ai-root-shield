# frozen_string_literal: true

require "spec_helper"

RSpec.describe AiRootShield::RaspProtection do
  let(:rasp_config) do
    {
      enable_anti_debug: true,
      enable_anti_tamper: true,
      enable_memory_protection: true,
      enable_integrity_monitor: true,
      enable_real_time_alerts: true,
      protection_interval: 0.1,
      critical_functions: [
        { method: "test_method", hash: "test_hash" }
      ]
    }
  end
  
  let(:rasp_protection) { described_class.new(rasp_config) }

  describe "#initialize" do
    it "initializes with default configuration" do
      rasp = described_class.new
      expect(rasp).to be_instance_of(described_class)
    end

    it "merges custom configuration" do
      rasp = described_class.new(enable_anti_debug: false)
      status = rasp.protection_status
      expect(status[:anti_debug_enabled]).to be false
    end
  end

  describe "#start_protection" do
    after { rasp_protection.stop_protection }

    it "starts RASP protection" do
      rasp_protection.start_protection
      status = rasp_protection.protection_status
      expect(status[:active]).to be true
    end

    it "does not start protection twice" do
      rasp_protection.start_protection
      rasp_protection.start_protection
      status = rasp_protection.protection_status
      expect(status[:active]).to be true
    end
  end

  describe "#stop_protection" do
    it "stops RASP protection" do
      rasp_protection.start_protection
      rasp_protection.stop_protection
      status = rasp_protection.protection_status
      expect(status[:active]).to be false
    end
  end

  describe "#protection_status" do
    it "returns protection status information" do
      status = rasp_protection.protection_status
      
      expect(status).to be_a(Hash)
      expect(status).to have_key(:active)
      expect(status).to have_key(:anti_debug_enabled)
      expect(status).to have_key(:anti_tamper_enabled)
      expect(status).to have_key(:memory_protection_enabled)
      expect(status).to have_key(:integrity_monitor_enabled)
      expect(status).to have_key(:events_detected)
    end
  end

  describe "#on_rasp_event" do
    it "registers event callbacks" do
      callback_called = false
      
      rasp_protection.on_rasp_event do |event|
        callback_called = true
        expect(event).to be_a(Hash)
        expect(event).to have_key(:type)
        expect(event).to have_key(:message)
        expect(event).to have_key(:timestamp)
      end
      
      rasp_protection.start_protection
      sleep(0.2) # Allow some monitoring cycles
      rasp_protection.stop_protection
      
      expect(callback_called).to be true
    end
  end

  describe "anti-debug protection" do
    let(:rasp_with_debug) { described_class.new(enable_anti_debug: true, enable_real_time_alerts: false) }

    it "detects ptrace protection" do
      result = rasp_with_debug.send(:ptrace_detected?)
      expect([true, false]).to include(result)
    end

    it "checks for debugger processes" do
      expect { rasp_with_debug.send(:check_debugger_processes) }.not_to raise_error
    end

    it "checks debug environment variables" do
      expect { rasp_with_debug.send(:check_debug_environment) }.not_to raise_error
    end
  end

  describe "anti-tamper protection" do
    let(:rasp_with_tamper) { described_class.new(enable_anti_tamper: true, enable_real_time_alerts: false) }

    it "calculates code integrity hashes" do
      expect { rasp_with_tamper.send(:calculate_code_integrity_hashes) }.not_to raise_error
    end

    it "monitors code integrity" do
      rasp_with_tamper.send(:calculate_code_integrity_hashes)
      expect { rasp_with_tamper.send(:monitor_code_integrity) }.not_to raise_error
    end
  end

  describe "memory protection" do
    let(:rasp_with_memory) { described_class.new(enable_memory_protection: true, enable_real_time_alerts: false) }

    it "checks for Frida injection" do
      expect { rasp_with_memory.send(:check_frida_injection) }.not_to raise_error
    end

    it "monitors memory patches" do
      expect { rasp_with_memory.send(:monitor_memory_patches) }.not_to raise_error
    end

    it "reads proc maps safely" do
      maps = rasp_with_memory.send(:read_proc_maps)
      expect(maps).to be_nil.or(be_a(String))
    end
  end

  describe "integrity monitoring" do
    let(:rasp_with_integrity) { described_class.new(enable_integrity_monitor: true, enable_real_time_alerts: false) }

    it "monitors critical functions" do
      expect { rasp_with_integrity.send(:monitor_critical_functions) }.not_to raise_error
    end

    it "validates function integrity" do
      function_info = { method: "test", hash: "abc123" }
      expect { rasp_with_integrity.send(:validate_function_integrity, function_info) }.not_to raise_error
    end
  end

  describe "event reporting" do
    let(:events_captured) { [] }
    let(:rasp_with_events) do
      described_class.new(
        enable_real_time_alerts: true,
        alert_callback: ->(event) { events_captured << event }
      )
    end

    it "reports RASP events" do
      rasp_with_events.send(:report_rasp_event, :debug_attempt, "Test debug event")
      
      expect(events_captured).not_to be_empty
      event = events_captured.first
      expect(event[:type]).to eq("DEBUG_ATTEMPT_DETECTED")
      expect(event[:message]).to eq("Test debug event")
      expect(event[:timestamp]).to be_a(Float)
    end

    it "handles multiple event callbacks" do
      callback1_called = false
      callback2_called = false
      
      rasp_with_events.on_rasp_event { |_| callback1_called = true }
      rasp_with_events.on_rasp_event { |_| callback2_called = true }
      
      rasp_with_events.send(:report_rasp_event, :tamper_detected, "Test tamper event")
      
      expect(callback1_called).to be true
      expect(callback2_called).to be true
    end
  end

  describe "protection actions" do
    let(:rasp_with_actions) { described_class.new(enable_real_time_alerts: false) }

    it "takes debug protection action" do
      expect { rasp_with_actions.send(:take_protection_action, :debug_attempt) }.not_to raise_error
    end

    it "takes tamper protection action" do
      expect { rasp_with_actions.send(:take_protection_action, :tamper_detected) }.not_to raise_error
    end

    it "takes injection protection action" do
      expect { rasp_with_actions.send(:take_protection_action, :injection_blocked) }.not_to raise_error
    end

    it "takes integrity protection action" do
      expect { rasp_with_actions.send(:take_protection_action, :integrity_violation) }.not_to raise_error
    end
  end

  describe "real-time monitoring" do
    let(:rasp_monitoring) { described_class.new(protection_interval: 0.05, enable_real_time_alerts: false) }

    after { rasp_monitoring.stop_protection }

    it "performs protection checks periodically" do
      rasp_monitoring.start_protection
      initial_time = rasp_monitoring.protection_status[:last_check]
      
      sleep(0.15)
      
      later_time = rasp_monitoring.protection_status[:last_check]
      expect(later_time).to be_a(Time)
      expect(initial_time).to be_a(Time)
      expect(later_time).to be >= initial_time
    end
  end
end
