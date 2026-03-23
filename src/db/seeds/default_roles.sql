INSERT INTO roles (name, description) VALUES
  ('admin',  'Full system access'),
  ('user',   'Standard user access'),
  ('viewer', 'Read-only access')
ON CONFLICT (name) DO NOTHING;

INSERT INTO permissions (name, resource, action) VALUES
  ('users:read',   'users',   'read'),
  ('users:write',  'users',   'write'),
  ('users:delete', 'users',   'delete'),
  ('posts:read',   'posts',   'read'),
  ('posts:write',  'posts',   'write'),
  ('posts:delete', 'posts',   'delete')
ON CONFLICT (name) DO NOTHING;