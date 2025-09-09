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
require_relative "ai_root_shield/certificate_pinning_helper"
require_relative "ai_root_shield/advanced_proxy_detector"
require_relative "ai_root_shield/enterprise_policy_manager"

module AiRootShield
  class Error < StandardError; end

  # Global instances
  @rasp_protection = nil
  @policy_manager = nil
  @certificate_pinning = nil
  @proxy_detector = nil

  # Main entry point for device scanning
  # @param device_logs_path [String] Path to device logs JSON file
  # @return [Hash] Risk assessment result with score and factors
  def self.scan_device(device_logs_path)
    scan_device_with_config(device_logs_path)
  end

  # Scan device with custom configuration and policy validation
  # @param device_logs_path [String] Path to device logs JSON file
  # @param config [Hash] Configuration options
  # @return [Hash] Risk assessment result with score, factors, and compliance
  def self.scan_device_with_config(device_logs_path, config = {})
    detector = Detector.new(config)
    scan_result = detector.scan(device_logs_path)
    
    # Add network security analysis if enabled
    if config[:enable_network_analysis]
      scan_result = enhance_with_network_analysis(scan_result, config)
    end
    
    # Add policy compliance validation if policy manager is configured
    if @policy_manager
      compliance_result = @policy_manager.validate_compliance(scan_result)
      scan_result[:compliance] = compliance_result
    end
    
    scan_result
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

  # Configure enterprise policy
  # @param policy_config [String, Hash] Policy file path or configuration hash
  # @return [EnterprisePolicyManager] Policy manager instance
  def self.configure_policy(policy_config)
    @policy_manager = EnterprisePolicyManager.new(policy_config)
  end

  # Configure certificate pinning
  # @param config [Hash] Certificate pinning configuration
  # @return [CertificatePinningHelper] Certificate pinning helper instance
  def self.configure_certificate_pinning(config = {})
    @certificate_pinning = CertificatePinningHelper.new(config)
  end

  # Configure proxy detection
  # @param config [Hash] Proxy detection configuration
  # @return [AdvancedProxyDetector] Proxy detector instance
  def self.configure_proxy_detection(config = {})
    @proxy_detector = AdvancedProxyDetector.new(config)
  end

  # Validate certificate pinning for a URL
  # @param url [String] URL to validate
  # @return [Hash] Validation result
  def self.validate_certificate_pinning(url)
    return { error: "Certificate pinning not configured" } unless @certificate_pinning
    
    cert_chain = @certificate_pinning.get_certificate_chain(url)
    @certificate_pinning.validate_pin(url, cert_chain)
  end

  # Detect proxy usage for an IP address
  # @param ip_address [String] IP address to analyze
  # @param additional_data [Hash] Additional network data
  # @return [Hash] Proxy detection result
  def self.detect_proxy(ip_address, additional_data = {})
    return { error: "Proxy detection not configured" } unless @proxy_detector
    
    @proxy_detector.detect_proxy(ip_address, additional_data)
  end

  # Get current RASP protection instance
  # @return [RaspProtection, nil] Current RASP protection instance
  def self.rasp_protection
    @rasp_protection
  end

  # Get current policy manager instance
  # @return [EnterprisePolicyManager, nil] Current policy manager instance
  def self.policy_manager
    @policy_manager
  end

  # Get current certificate pinning helper instance
  # @return [CertificatePinningHelper, nil] Current certificate pinning helper instance
  def self.certificate_pinning
    @certificate_pinning
  end

  # Get current proxy detector instance
  # @return [AdvancedProxyDetector, nil] Current proxy detector instance
  def self.proxy_detector
    @proxy_detector
  end

  # Check if RASP protection is active
  # @return [Boolean] True if RASP protection is active
  def self.rasp_active?
    @rasp_protection&.protection_status&.dig(:active) || false
  end

  # Get comprehensive security status
  # @return [Hash] Security status across all components
  def self.security_status
    {
      version: VERSION,
      rasp_active: rasp_active?,
      policy_configured: !@policy_manager.nil?,
      certificate_pinning_configured: !@certificate_pinning.nil?,
      proxy_detection_configured: !@proxy_detector.nil?,
      components: {
        rasp: @rasp_protection&.protection_status,
        policy: @policy_manager&.policy_statistics,
        certificate_pinning: @certificate_pinning&.pinning_status,
        proxy_detection: @proxy_detector&.detection_statistics
      }
    }
  end

  # Get version information
  # @return [String] Current version
  def self.version
    VERSION
  end

  private

  # Enhance scan result with network security analysis
  # @param scan_result [Hash] Original scan result
  # @param config [Hash] Configuration options
  # @return [Hash] Enhanced scan result
  def self.enhance_with_network_analysis(scan_result, config)
    network_analysis = {}
    
    # Add proxy detection if configured
    if @proxy_detector && config[:target_ip]
      proxy_result = @proxy_detector.detect_proxy(config[:target_ip], config[:network_data] || {})
      network_analysis[:proxy_detection] = proxy_result
      
      # Add proxy indicators to risk factors if detected
      if proxy_result[:proxy_detected]
        scan_result[:factors] ||= []
        proxy_result[:proxy_types].each do |type|
          scan_result[:factors] << "NETWORK_#{type.upcase}_DETECTED"
        end
      end
    end
    
    # Add certificate pinning validation if configured
    if @certificate_pinning && config[:target_url]
      pinning_result = validate_certificate_pinning(config[:target_url])
      network_analysis[:certificate_pinning] = pinning_result
      
      # Add certificate pinning failure to risk factors if invalid
      unless pinning_result[:valid]
        scan_result[:factors] ||= []
        scan_result[:factors] << "CERTIFICATE_PINNING_FAILED"
      end
    end
    
    scan_result[:network_analysis] = network_analysis unless network_analysis.empty?
    scan_result
  end
end
