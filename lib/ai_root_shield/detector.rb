# frozen_string_literal: true

require "json"

module AiRootShield
  # Main detector class that orchestrates all security checks
  class Detector
    DEFAULT_CONFIG = {
      enable_root_detection: true,
      enable_emulator_detection: true,
      enable_hooking_detection: true,
      enable_integrity_checks: true,
      enable_network_analysis: true,
      risk_threshold: 50
    }.freeze

    def initialize(config = {})
      @config = DEFAULT_CONFIG.merge(config)
      @analyzers = initialize_analyzers
    end

    # Perform comprehensive device security scan
    # @param device_logs_path [String] Path to device logs JSON file
    # @return [Hash] Scan results with risk score and detected factors
    def scan(device_logs_path)
      device_data = DeviceLogParser.parse(device_logs_path)
      
      detected_factors = []
      risk_scores = []

      @analyzers.each do |analyzer|
        next unless analyzer_enabled?(analyzer)
        
        result = analyzer.analyze(device_data)
        detected_factors.concat(result[:factors])
        risk_scores << result[:risk_score]
      end

      overall_risk = RiskCalculator.calculate_overall_risk(risk_scores, detected_factors)

      {
        risk_score: overall_risk,
        factors: detected_factors.uniq,
        timestamp: Time.now.to_i,
        version: AiRootShield::VERSION
      }
    end

    private

    def initialize_analyzers
      [
        Analyzers::RootDetector.new,
        Analyzers::EmulatorDetector.new,
        Analyzers::HookingDetector.new,
        Analyzers::IntegrityChecker.new,
        Analyzers::NetworkAnalyzer.new
      ]
    end

    def analyzer_enabled?(analyzer)
      case analyzer.class.name.split("::").last
      when "RootDetector"
        @config[:enable_root_detection]
      when "EmulatorDetector"
        @config[:enable_emulator_detection]
      when "HookingDetector"
        @config[:enable_hooking_detection]
      when "IntegrityChecker"
        @config[:enable_integrity_checks]
      when "NetworkAnalyzer"
        @config[:enable_network_analysis]
      else
        true
      end
    end
  end
end
