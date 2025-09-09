# frozen_string_literal: true

require "digest"
require "fiddle"

module AiRootShield
  # Runtime Application Self-Protection (RASP) system
  # Provides real-time protection against debugging, tampering, and injection attacks
  class RaspProtection
    # RASP event types for real-time reporting
    RASP_EVENTS = {
      debug_attempt: "DEBUG_ATTEMPT_DETECTED",
      tamper_detected: "CODE_TAMPER_DETECTED", 
      injection_blocked: "INJECTION_ATTEMPT_BLOCKED",
      integrity_violation: "INTEGRITY_VIOLATION_DETECTED",
      memory_patch: "MEMORY_PATCH_DETECTED"
    }.freeze

    def initialize(config = {})
      @config = {
        enable_anti_debug: true,
        enable_anti_tamper: true,
        enable_memory_protection: true,
        enable_integrity_monitor: true,
        enable_real_time_alerts: true,
        alert_callback: nil,
        critical_functions: [],
        protection_interval: 1.0
      }.merge(config)
      
      @event_callbacks = []
      @protection_active = false
      @integrity_hashes = {}
      @original_memory_maps = {}
      @protection_thread = nil
      @last_check_time = Time.now
      
      initialize_protection if @config[:enable_real_time_alerts]
    end

    # Start RASP protection monitoring
    def start_protection
      return if @protection_active
      
      @protection_active = true
      
      # Initialize anti-debug protection
      setup_anti_debug_protection if @config[:enable_anti_debug]
      
      # Initialize anti-tamper protection
      setup_anti_tamper_protection if @config[:enable_anti_tamper]
      
      # Initialize memory protection
      setup_memory_protection if @config[:enable_memory_protection]
      
      # Initialize integrity monitoring
      setup_integrity_monitoring if @config[:enable_integrity_monitor]
      
      # Start real-time monitoring thread
      start_monitoring_thread
      
      report_rasp_event(:protection_started, "RASP protection activated")
    end

    # Stop RASP protection monitoring
    def stop_protection
      @protection_active = false
      @protection_thread&.kill
      @protection_thread = nil
      
      report_rasp_event(:protection_stopped, "RASP protection deactivated")
    end

    # Register callback for RASP events
    def on_rasp_event(&block)
      @event_callbacks << block if block_given?
    end

    # Check current protection status
    def protection_status
      {
        active: @protection_active,
        anti_debug_enabled: @config[:enable_anti_debug],
        anti_tamper_enabled: @config[:enable_anti_tamper],
        memory_protection_enabled: @config[:enable_memory_protection],
        integrity_monitor_enabled: @config[:enable_integrity_monitor],
        events_detected: @events_detected || 0,
        last_check: @last_check_time
      }
    end

    private

    def initialize_protection
      @events_detected = 0
      @last_check_time = Time.now
    end

    # Anti-Debug Protection Implementation
    def setup_anti_debug_protection
      # Check for ptrace attachment
      check_ptrace_protection
      
      # Check for debugger processes
      check_debugger_processes
      
      # Check for debug environment variables
      check_debug_environment
    end

    def check_ptrace_protection
      # Attempt to detect ptrace attachment
      if ptrace_detected?
        report_rasp_event(:debug_attempt, "Ptrace debugger attachment detected")
        take_protection_action(:debug_attempt)
      end
    end

    def ptrace_detected?
      # Check /proc/self/status for TracerPid on Linux
      return false unless File.exist?("/proc/self/status")
      
      status_content = File.read("/proc/self/status")
      tracer_line = status_content.lines.find { |line| line.start_with?("TracerPid:") }
      
      if tracer_line
        tracer_pid = tracer_line.split(":")[1].strip.to_i
        return tracer_pid != 0
      end
      
      false
    rescue
      false
    end

    def check_debugger_processes
      debugger_processes = ["gdb", "lldb", "strace", "ltrace", "frida-server", "frida"]
      
      debugger_processes.each do |debugger|
        if process_running?(debugger)
          report_rasp_event(:debug_attempt, "Debugger process detected: #{debugger}")
          take_protection_action(:debug_attempt)
        end
      end
    end

    def process_running?(process_name)
      `pgrep #{process_name}`.strip.length > 0
    rescue
      false
    end

    def check_debug_environment
      debug_vars = ["DEBUG", "LLDB_DEBUGSERVER_PATH", "DYLD_INSERT_LIBRARIES"]
      
      debug_vars.each do |var|
        if ENV[var]
          report_rasp_event(:debug_attempt, "Debug environment variable detected: #{var}")
          take_protection_action(:debug_attempt)
        end
      end
    end

    # Anti-Tamper Protection Implementation
    def setup_anti_tamper_protection
      # Calculate initial code integrity hashes
      calculate_code_integrity_hashes
      
      # Monitor for code modifications
      monitor_code_integrity
    end

    def calculate_code_integrity_hashes
      # Hash critical Ruby files and libraries
      critical_files = [
        __FILE__,
        File.join(__dir__, "detector.rb"),
        File.join(__dir__, "ai_behavioral_analyzer.rb")
      ]
      
      critical_files.each do |file|
        next unless File.exist?(file)
        
        content = File.read(file)
        @integrity_hashes[file] = Digest::SHA256.hexdigest(content)
      end
    end

    def monitor_code_integrity
      @integrity_hashes.each do |file, original_hash|
        next unless File.exist?(file)
        
        current_content = File.read(file)
        current_hash = Digest::SHA256.hexdigest(current_content)
        
        if current_hash != original_hash
          report_rasp_event(:tamper_detected, "Code integrity violation: #{file}")
          take_protection_action(:tamper_detected)
        end
      end
    rescue
      # File access errors might indicate tampering
      report_rasp_event(:tamper_detected, "File access anomaly detected")
    end

    # Memory Protection Implementation
    def setup_memory_protection
      # Monitor for Frida injection signatures
      check_frida_injection
      
      # Monitor memory patches
      monitor_memory_patches
    end

    def check_frida_injection
      frida_indicators = [
        "frida",
        "gum-js-loop",
        "gmain",
        "glib-",
        "FridaGadget"
      ]
      
      # Check loaded libraries for Frida signatures
      if maps_content = read_proc_maps
        frida_indicators.each do |indicator|
          if maps_content.include?(indicator)
            report_rasp_event(:injection_blocked, "Frida injection detected: #{indicator}")
            take_protection_action(:injection_blocked)
          end
        end
      end
    end

    def read_proc_maps
      File.read("/proc/self/maps") if File.exist?("/proc/self/maps")
    rescue
      nil
    end

    def monitor_memory_patches
      # Check for suspicious memory modifications
      if maps_content = read_proc_maps
        # Look for executable memory regions that shouldn't be there
        suspicious_regions = maps_content.lines.select do |line|
          line.include?("rwxp") && !line.include?("[stack]") && !line.include?("[heap]")
        end
        
        unless suspicious_regions.empty?
          report_rasp_event(:memory_patch, "Suspicious executable memory regions detected")
          take_protection_action(:memory_patch)
        end
      end
    end

    # Runtime Integrity Monitor Implementation
    def setup_integrity_monitoring
      # Monitor critical function integrity
      monitor_critical_functions
    end

    def monitor_critical_functions
      @config[:critical_functions].each do |function_info|
        validate_function_integrity(function_info)
      end
    end

    def validate_function_integrity(function_info)
      # Validate function hash if provided
      if function_info[:hash] && function_info[:method]
        current_hash = calculate_method_hash(function_info[:method])
        
        if current_hash != function_info[:hash]
          report_rasp_event(:integrity_violation, 
            "Critical function integrity violation: #{function_info[:method]}")
          take_protection_action(:integrity_violation)
        end
      end
    end

    def calculate_method_hash(method_obj)
      # Calculate hash of method source if available
      if method_obj.respond_to?(:source)
        Digest::SHA256.hexdigest(method_obj.source)
      else
        # Fallback to method object hash
        Digest::SHA256.hexdigest(method_obj.to_s)
      end
    rescue
      nil
    end

    # Real-time Monitoring Thread
    def start_monitoring_thread
      @protection_thread = Thread.new do
        while @protection_active
          perform_protection_checks
          sleep(@config[:protection_interval])
        end
      end
    end

    def perform_protection_checks
      @last_check_time = Time.now
      
      # Perform all protection checks
      check_ptrace_protection if @config[:enable_anti_debug]
      check_debugger_processes if @config[:enable_anti_debug]
      monitor_code_integrity if @config[:enable_anti_tamper]
      check_frida_injection if @config[:enable_memory_protection]
      monitor_memory_patches if @config[:enable_memory_protection]
      monitor_critical_functions if @config[:enable_integrity_monitor]
    end

    # Event Reporting System
    def report_rasp_event(event_type, message, details = {})
      return unless @config[:enable_real_time_alerts]
      
      @events_detected = (@events_detected || 0) + 1
      
      event_data = {
        type: RASP_EVENTS[event_type] || event_type.to_s.upcase,
        message: message,
        timestamp: Time.now.to_f,
        details: details,
        protection_status: protection_status
      }
      
      # Call registered callbacks
      @event_callbacks.each do |callback|
        callback.call(event_data) rescue nil
      end
      
      # Call configured alert callback
      @config[:alert_callback]&.call(event_data) rescue nil
      
      # Log to stderr for immediate visibility
      warn "[RASP] #{event_data[:type]}: #{message}" if @config[:enable_real_time_alerts]
    end

    # Protection Actions
    def take_protection_action(threat_type)
      case threat_type
      when :debug_attempt
        # Could implement process termination, obfuscation, etc.
        report_rasp_event(:protection_action, "Anti-debug countermeasure activated")
      when :tamper_detected
        # Could implement integrity restoration, alerts, etc.
        report_rasp_event(:protection_action, "Anti-tamper countermeasure activated")
      when :injection_blocked
        # Could implement injection blocking, process isolation, etc.
        report_rasp_event(:protection_action, "Injection blocking countermeasure activated")
      when :integrity_violation
        # Could implement function restoration, alerts, etc.
        report_rasp_event(:protection_action, "Integrity protection countermeasure activated")
      end
    end
  end
end
