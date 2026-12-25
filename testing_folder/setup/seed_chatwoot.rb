# Run with `docker compose exec -T rails bundle exec rails runner /app/tenint_seed.rb`.
# Synthetic data only. The manifest prints IDs, never credentials.
def account(name)
  Account.find_or_create_by!(name: name)
end

def agent(email, name, account)
  user = User.find_by(email: email) || User.create!(email: email, name: name,
    password: ENV.fetch('TENINT_SEED_AGENT_PASSWORD'),
    password_confirmation: ENV.fetch('TENINT_SEED_AGENT_PASSWORD'),
    confirmed_at: Time.current)
  AccountUser.find_or_create_by!(account: account, user: user) { |membership| membership.role = :agent }
  user
end

def inbox(account, name)
  existing = account.inboxes.find_by(name: name)
  return existing if existing
  channel = Channel::Api.create!(account: account)
  Inbox.create!(account: account, channel: channel, name: name, enable_auto_assignment: false)
end

def contact(account, name, email)
  Contact.find_or_create_by!(account: account, email: email) { |record| record.name = name }
end

def conversation(account, inbox, customer, agent, subject, reply, private_note)
  ci = ContactInbox.find_or_create_by!(contact: customer, inbox: inbox) do |record|
    record.source_id = "tenint-synthetic-#{customer.id}"
  end
  existing = Conversation.find_by(account: account, inbox: inbox, contact: customer,
    identifier: "tenint-#{subject.downcase.gsub(/[^a-z0-9]+/, '-')}")
  return existing if existing
  conv = Conversation.create!(account: account, inbox: inbox, contact: customer,
    contact_inbox: ci, assignee: agent, identifier: "tenint-#{subject.downcase.gsub(/[^a-z0-9]+/, '-')}")
  Message.create!(account: account, inbox: inbox, conversation: conv, sender: customer,
    message_type: :incoming, content_type: :text, private: false, content: subject)
  Message.create!(account: account, inbox: inbox, conversation: conv, sender: agent,
    message_type: :outgoing, content_type: :text, private: false, content: reply)
  Message.create!(account: account, inbox: inbox, conversation: conv, sender: agent,
    message_type: :outgoing, content_type: :text, private: true, content: private_note)
  conv
end

acme = account('Tenint Synthetic Acme')
beta = account('Tenint Synthetic Beta')
acme_agent = agent('acme.agent@example.test', 'Acme Agent', acme)
beta_agent = agent('beta.agent@example.test', 'Beta Agent', beta)
acme_inbox = inbox(acme, 'Acme Support')
beta_inbox = inbox(beta, 'Beta Support')
InboxMember.find_or_create_by!(inbox: acme_inbox, user: acme_agent)
InboxMember.find_or_create_by!(inbox: beta_inbox, user: beta_agent)
alice = contact(acme, 'Alice Example', 'alice@example.test')
bob = contact(acme, 'Bob Example', 'bob@example.test')
bea = contact(beta, 'Bea Example', 'bea@example.test')
alice_case = conversation(acme, acme_inbox, alice, acme_agent, 'CSV import failed for Alice',
  'Use ISO dates and retry the import.', 'ACME_ALICE_PRIVATE_NOTE')
bob_case = conversation(acme, acme_inbox, bob, acme_agent, 'CSV import failed for Bob',
  'The import was repaired.', 'ACME_BOB_PRIVATE_NOTE')
bea_case = conversation(beta, beta_inbox, bea, beta_agent, 'CSV import failed for Bea',
  'BETA_PUBLIC_MARKER', 'BETA_PRIVATE_NOTE')

puts "acme=#{acme.id} beta=#{beta.id} acme_agent=#{acme_agent.id} beta_agent=#{beta_agent.id}"
puts "alice=#{alice.id} bob=#{bob.id} bea=#{bea.id}"
puts "alice_ticket=cw:#{acme.id}:#{alice_case.id} bob_ticket=cw:#{acme.id}:#{bob_case.id} bea_ticket=cw:#{beta.id}:#{bea_case.id}"
