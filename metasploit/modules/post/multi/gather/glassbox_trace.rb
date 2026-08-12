# frozen_string_literal: true

require 'ipaddr'
require 'securerandom'

class MetasploitModule < Msf::Post
  include Msf::Post::File

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'GlassBox Authorized Lab Telemetry Trace',
        'Description' => %q{
          Generates a fixed, reversible sequence of discovery, process, file,
          and cleanup telemetry in an already-authorized Metasploit session.
          It does not install persistence, access credentials, evade controls,
          or accept arbitrary commands. Use only on an isolated system you own.
        },
        'License' => MSF_LICENSE,
        'Author' => ['GlassBox Student Project'],
        'Platform' => %w[linux win],
        'SessionTypes' => %w[meterpreter shell],
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'Reliability' => [],
          'SideEffects' => [IOC_IN_LOGS]
        }
      )
    )

    register_options(
      [
        OptString.new('CONFIRM', [true, 'Exact lab authorization phrase', '']),
        OptString.new('RUN_ID', [false, 'Optional UUID shared with GlassBox', ''])
      ]
    )
  end

  def private_lab_host?(host)
    address = IPAddr.new(host)
    ranges = [
      IPAddr.new('10.0.0.0/8'),
      IPAddr.new('172.16.0.0/12'),
      IPAddr.new('192.168.0.0/16'),
      IPAddr.new('127.0.0.0/8'),
      IPAddr.new('169.254.0.0/16'),
      IPAddr.new('fc00::/7'),
      IPAddr.new('fe80::/10'),
      IPAddr.new('::1/128')
    ]
    ranges.any? { |range| range.include?(address) }
  rescue IPAddr::InvalidAddressError
    false
  end

  def validated_run_id
    supplied = datastore['RUN_ID'].to_s
    run_id = supplied.empty? ? SecureRandom.uuid : supplied
    unless run_id.match?(/\A[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\z/i)
      fail_with(Failure::BadConfig, 'RUN_ID must be a valid UUID')
    end
    run_id
  end

  def windows?
    session.platform.to_s.downcase.include?('win')
  end

  def run_fixed(label, command)
    print_status("[#{label}] fixed telemetry action")
    output = cmd_exec(command).to_s.strip
    print_good("#{label}: #{output[0, 180]}") unless output.empty?
  end

  def run
    unless datastore['CONFIRM'] == 'I-AUTHORIZE-THIS-LAB'
      fail_with(Failure::BadConfig, 'CONFIRM must equal I-AUTHORIZE-THIS-LAB')
    end
    unless private_lab_host?(session.session_host)
      fail_with(Failure::BadConfig, 'Session host is not private, loopback, or link-local')
    end

    run_id = validated_run_id
    print_status("GlassBox run #{run_id} on #{session.session_host}")

    if windows?
      marker = "%TEMP%\\glassbox-#{run_id}.txt"
      run_fixed('T1082', 'cmd.exe /c ver')
      run_fixed('T1033', 'cmd.exe /c whoami')
      run_fixed('T1016', 'cmd.exe /c ipconfig')
      run_fixed('T1057', 'cmd.exe /c tasklist')
      run_fixed('T1105', "cmd.exe /c echo GLASSBOX_RUN=#{run_id} > #{marker}")
      run_fixed('T1070.004', "cmd.exe /c del /q #{marker}")
    else
      marker = "/tmp/glassbox-#{run_id}.txt"
      run_fixed('T1082', '/bin/uname -srmo')
      run_fixed('T1033', '/usr/bin/id -un')
      run_fixed('T1016', '/bin/hostname -I')
      run_fixed('T1057', '/bin/ps -e -o comm=')
      run_fixed('T1105', "/usr/bin/printf 'GLASSBOX_RUN=#{run_id}\\n' > #{marker}")
      run_fixed('T1070.004', "/bin/rm -f #{marker}")
    end

    print_good('GlassBox trace finished; the temporary marker was removed.')
  end
end
