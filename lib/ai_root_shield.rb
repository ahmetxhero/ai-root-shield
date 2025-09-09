# frozen_string_literal: true

require_relative "ai_root_shield/version"
require_relative "ai_root_shield/detector"
require_relative "ai_root_shield/analyzers/root_detector"
require_relative "ai_root_shield/analyzers/emulator_detector"
require_relative "ai_root_shield/analyzers/hooking_detector"
require_relative "ai_root_shield/analyzers/integrity_checker"
require_relative "ai_root_shield/analyzers/network_analyzer"
require_relative "ai_root_shield/ai_behavioral_analyzer"
require_relative "ai_root_shield/rasp_protection"
require_relative "ai_root_shield/risk_calculator"
require_relative "ai_root_shield/device_log_parser"

module AiRootShield
  class Error < StandardError; end

  # Global RASP protection instance
  @rasp_protection = nil

  # Main entry point for device scanning
  # @param device_logs_path [String] Path to device logs JSON file
  # @return [Hash] Risk assessment result with score and factors
  def self.scan_device(device_logs_path)
    scan_device_with_config(device_logs_path)
  end

  # Scan device with custom configuration
  # @param device_logs_path [String] Path to device logs JSON file
  # @param config [Hash] Configuration options
  # @return [Hash] Risk assessment result with score and factors
  def self.scan_device_with_config(device_logs_path, config = {})
    detector = Detector.new(config)
    detector.scan(device_logs_path)
  end

  # Start RASP protection
  # @param config [Hash] RASP configuration options
  # @return [RaspProtection] RASP protection instance
  def self.start_rasp_protection(config = {})
    @rasp_protection = RaspProtection.new(config)
    @rasp_protection.start_protection
    @rasp_protection
  end

  # Stop RASP protection
  def self.stop_rasp_protection
    @rasp_protection&.stop_protection
    @rasp_protection = nil
  end

  # Get current RASP protection instance
  # @return [RaspProtection, nil] Current RASP protection instance
  def self.rasp_protection
    @rasp_protection
  end

  # Check if RASP protection is active
  # @return [Boolean] True if RASP protection is active
  def self.rasp_active?
    @rasp_protection&.protection_status&.dig(:active) || false
  end

  # Get version information
  # @return [String] Current version
  def self.version
    VERSION
  end
end
