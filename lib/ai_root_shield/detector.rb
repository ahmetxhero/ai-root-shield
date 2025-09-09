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
      enable_ai_behavioral_analysis: true,
      risk_threshold: 50,
      ai_confidence_threshold: 0.7
    }.freeze

    def initialize(config = {})
      @config = DEFAULT_CONFIG.merge(config)
      @analyzers = initialize_analyzers
      @ai_analyzer = AiBehavioralAnalyzer.new if @config[:enable_ai_behavioral_analysis]
    end

    # Perform comprehensive device security scan
    # @param device_logs_path [String] Path to device logs JSON file
    # @return [Hash] Scan results with risk score and detected factors
    def scan(device_logs_path)
      device_data = DeviceLogParser.parse(device_logs_path)
      
      detected_factors = []
      risk_scores = []
      ai_result = nil

      @analyzers.each do |analyzer|
        next unless analyzer_enabled?(analyzer)
        
        result = analyzer.analyze(device_data)
        detected_factors.concat(result[:factors])
        risk_scores << result[:risk_score]
      end

      # Perform AI behavioral analysis if enabled
      if @ai_analyzer && @config[:enable_ai_behavioral_analysis]
        ai_result = @ai_analyzer.analyze(device_data)
        detected_factors.concat(ai_result[:behavioral_factors])
        risk_scores << ai_result[:behavioral_risk_score]
      end

      overall_risk = RiskCalculator.calculate_overall_risk(
        risk_scores, 
        detected_factors,
        ai_confidence: ai_result&.dig(:ai_confidence)
      )

      result = {
        risk_score: overall_risk,
        factors: detected_factors.uniq,
        timestamp: Time.now.to_i,
        version: AiRootShield::VERSION
      }

      # Add AI-specific results if available
      if ai_result
        result.merge!({
          ai_confidence: ai_result[:ai_confidence],
          ml_emulator_score: ai_result[:ml_emulator_score],
          anomaly_indicators: ai_result[:anomaly_indicators]
        })
      end

      result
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
      when "AiBehavioralAnalyzer"
        @config[:enable_ai_behavioral_analysis]
      else
        true
      end
    end
  end
end
