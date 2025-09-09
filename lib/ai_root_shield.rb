# frozen_string_literal: true

require_relative "ai_root_shield/version"
require_relative "ai_root_shield/detector"
require_relative "ai_root_shield/analyzers/root_detector"
require_relative "ai_root_shield/analyzers/emulator_detector"
require_relative "ai_root_shield/analyzers/hooking_detector"
require_relative "ai_root_shield/analyzers/integrity_checker"
require_relative "ai_root_shield/analyzers/network_analyzer"
require_relative "ai_root_shield/ai_behavioral_analyzer"
require_relative "ai_root_shield/risk_calculator"
require_relative "ai_root_shield/device_log_parser"

module AiRootShield
  class Error < StandardError; end

  # Main entry point for device scanning
  # @param device_logs_path [String] Path to device logs JSON file
  # @return [Hash] Risk assessment result with score and factors
  def self.scan_device(device_logs_path)
    Detector.new.scan(device_logs_path)
  end

  # Scan device with custom configuration
  # @param device_logs_path [String] Path to device logs JSON file
  # @param config [Hash] Configuration options
  # @return [Hash] Risk assessment result with score and factors
  def self.scan_device_with_config(device_logs_path, config = {})
    Detector.new(config).scan(device_logs_path)
  end

  # Get version information
  # @return [String] Current version
  def self.version
    VERSION
  end
end
