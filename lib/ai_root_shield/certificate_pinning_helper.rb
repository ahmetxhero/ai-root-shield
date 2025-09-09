# frozen_string_literal: true

require "openssl"
require "net/http"
require "uri"

module AiRootShield
  # Certificate pinning helper for TLS public key pinning integration
  class CertificatePinningHelper
    # Supported hash algorithms for pinning
    SUPPORTED_ALGORITHMS = %w[sha256 sha1].freeze
    
    # Common certificate authorities and their pins
    COMMON_CA_PINS = {
      "letsencrypt" => [
        "sha256/YLh1dUR9y6Kja30RrAn7JKnbQG/uEtLMkBgFF2Fuihg=", # ISRG Root X1
        "sha256/sRHdihwgkaib1P1gxX8HFszlD+7/gTfNvuAybgLPNis="  # ISRG Root X2
      ],
      "digicert" => [
        "sha256/WoiWRyIOVNa9ihaBciRSC7XHjliYS9VwUGOIud4PB18=", # DigiCert Global Root G2
        "sha256/RRM1dGqnDFsCJXBTHky16vi1obOlCgFFn/yOhI/y+ho="  # DigiCert Global Root CA
      ],
      "google" => [
        "sha256/KwccWaCgrnaw6tsrrSO61FgLacNgG2MMLq8GE6+oP5I=", # GTS Root R1
        "sha256/FEzVOUp4dF3gI0ZVPRJhFbSD608T5Wx5Bp0+jBw/gQo="  # GTS Root R2
      ]
    }.freeze

    def initialize(config = {})
      @config = {
        algorithm: "sha256",
        backup_pins: [],
        pin_validation_enabled: true,
        allow_backup_pins: true,
        strict_mode: false
      }.merge(config)
      
      @pinned_hosts = {}
      @validation_cache = {}
    end

    # Add certificate pin for a host
    # @param host [String] Hostname to pin
    # @param pins [Array<String>] Array of certificate pins
    # @param options [Hash] Additional options
    def add_pin(host, pins, options = {})
      normalized_host = normalize_host(host)
      
      @pinned_hosts[normalized_host] = {
        pins: Array(pins),
        algorithm: options[:algorithm] || @config[:algorithm],
        backup_pins: options[:backup_pins] || [],
        strict_mode: options[:strict_mode] || @config[:strict_mode],
        added_at: Time.now
      }
    end

    # Validate certificate chain against pinned certificates
    # @param host [String] Hostname being validated
    # @param cert_chain [Array<OpenSSL::X509::Certificate>] Certificate chain
    # @return [Hash] Validation result
    def validate_pin(host, cert_chain)
      normalized_host = normalize_host(host)
      pin_config = @pinned_hosts[normalized_host]
      
      return { valid: true, reason: "no_pin_configured" } unless pin_config
      
      # Check cache first
      cache_key = generate_cache_key(host, cert_chain)
      return @validation_cache[cache_key] if @validation_cache[cache_key]
      
      result = perform_pin_validation(pin_config, cert_chain)
      
      # Cache result for performance
      @validation_cache[cache_key] = result
      
      result
    end

    # Extract certificate pin from certificate
    # @param certificate [OpenSSL::X509::Certificate] Certificate to extract pin from
    # @param algorithm [String] Hash algorithm to use
    # @return [String] Certificate pin
    def extract_pin(certificate, algorithm = "sha256")
      public_key_der = certificate.public_key.to_der
      
      case algorithm.downcase
      when "sha256"
        digest = OpenSSL::Digest::SHA256.digest(public_key_der)
        "sha256/#{[digest].pack('m0')}"
      when "sha1"
        digest = OpenSSL::Digest::SHA1.digest(public_key_der)
        "sha1/#{[digest].pack('m0')}"
      else
        raise ArgumentError, "Unsupported algorithm: #{algorithm}"
      end
    end

    # Get certificate chain from URL
    # @param url [String] URL to get certificate chain from
    # @return [Array<OpenSSL::X509::Certificate>] Certificate chain
    def get_certificate_chain(url)
      uri = URI.parse(url)
      return [] unless uri.scheme == "https"
      
      cert_chain = []
      
      begin
        tcp_socket = TCPSocket.new(uri.host, uri.port || 443)
        ssl_context = OpenSSL::SSL::SSLContext.new
        ssl_context.verify_mode = OpenSSL::SSL::VERIFY_NONE
        
        ssl_socket = OpenSSL::SSL::SSLSocket.new(tcp_socket, ssl_context)
        ssl_socket.hostname = uri.host
        ssl_socket.connect
        
        cert_chain = ssl_socket.peer_cert_chain || []
        
        ssl_socket.close
        tcp_socket.close
      rescue => e
        # Log error but don't raise to allow graceful handling
        warn "Certificate chain retrieval failed for #{url}: #{e.message}"
      end
      
      cert_chain
    end

    # Generate pins for a URL
    # @param url [String] URL to generate pins for
    # @param algorithm [String] Hash algorithm to use
    # @return [Array<String>] Generated pins
    def generate_pins_for_url(url, algorithm = "sha256")
      cert_chain = get_certificate_chain(url)
      return [] if cert_chain.empty?
      
      cert_chain.map { |cert| extract_pin(cert, algorithm) }
    end

    # Validate current pinning configuration
    # @return [Hash] Validation report
    def validate_configuration
      report = {
        total_pins: @pinned_hosts.size,
        valid_pins: 0,
        invalid_pins: 0,
        issues: []
      }
      
      @pinned_hosts.each do |host, config|
        begin
          # Test connectivity and pin validation
          test_url = "https://#{host}"
          cert_chain = get_certificate_chain(test_url)
          
          if cert_chain.empty?
            report[:issues] << "Cannot retrieve certificate chain for #{host}"
            report[:invalid_pins] += 1
          else
            validation_result = perform_pin_validation(config, cert_chain)
            if validation_result[:valid]
              report[:valid_pins] += 1
            else
              report[:invalid_pins] += 1
              report[:issues] << "Pin validation failed for #{host}: #{validation_result[:reason]}"
            end
          end
        rescue => e
          report[:invalid_pins] += 1
          report[:issues] << "Error validating #{host}: #{e.message}"
        end
      end
      
      report
    end

    # Get pinning status for all configured hosts
    # @return [Hash] Pinning status
    def pinning_status
      {
        enabled: @config[:pin_validation_enabled],
        total_hosts: @pinned_hosts.size,
        hosts: @pinned_hosts.keys,
        cache_size: @validation_cache.size,
        configuration: @config
      }
    end

    # Clear validation cache
    def clear_cache
      @validation_cache.clear
    end

    # Remove pin for host
    # @param host [String] Host to remove pin for
    def remove_pin(host)
      normalized_host = normalize_host(host)
      @pinned_hosts.delete(normalized_host)
      
      # Clear related cache entries
      @validation_cache.delete_if { |key, _| key.include?(normalized_host) }
    end

    # Load pins from common CA configurations
    # @param ca_name [String] CA name (letsencrypt, digicert, google)
    # @param hosts [Array<String>] Hosts to apply CA pins to
    def load_ca_pins(ca_name, hosts)
      ca_pins = COMMON_CA_PINS[ca_name.downcase]
      raise ArgumentError, "Unknown CA: #{ca_name}" unless ca_pins
      
      Array(hosts).each do |host|
        add_pin(host, ca_pins, backup_pins: ca_pins)
      end
    end

    private

    def normalize_host(host)
      # Remove protocol and path, keep only hostname
      host.gsub(/^https?:\/\//, "").split("/").first.downcase
    end

    def generate_cache_key(host, cert_chain)
      cert_fingerprints = cert_chain.map { |cert| cert.to_der }.join
      "#{normalize_host(host)}_#{Digest::SHA256.hexdigest(cert_fingerprints)}"
    end

    def perform_pin_validation(pin_config, cert_chain)
      return { valid: false, reason: "empty_certificate_chain" } if cert_chain.empty?
      
      algorithm = pin_config[:algorithm]
      expected_pins = pin_config[:pins] + (pin_config[:backup_pins] || [])
      
      # Extract pins from certificate chain
      actual_pins = cert_chain.map { |cert| extract_pin(cert, algorithm) }
      
      # Check if any actual pin matches expected pins
      matching_pins = actual_pins & expected_pins
      
      if matching_pins.any?
        {
          valid: true,
          reason: "pin_match_found",
          matched_pins: matching_pins,
          algorithm: algorithm
        }
      else
        {
          valid: false,
          reason: "no_pin_match",
          expected_pins: expected_pins,
          actual_pins: actual_pins,
          algorithm: algorithm
        }
      end
    end
  end
end
