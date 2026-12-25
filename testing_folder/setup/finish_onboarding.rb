SuperAdmin.find_by(email: 'tenint.admin@example.test') || SuperAdmin.create!(
  name: 'Tenint Test Admin',
  email: 'tenint.admin@example.test',
  password: ENV.fetch('TENINT_SEED_AGENT_PASSWORD'),
  password_confirmation: ENV.fetch('TENINT_SEED_AGENT_PASSWORD'),
  confirmed_at: Time.current
)
Redis::Alfred.delete(Redis::Alfred::CHATWOOT_INSTALLATION_ONBOARDING)
puts 'Local Chatwoot onboarding complete.'
