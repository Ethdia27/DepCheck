import { User } from '@example/api';
import { createElement } from 'react';
import { createRoot } from 'react-dom/client';

const user = User.parse({ id: '1', name: 'Ada' });
createRoot(document.body).render(createElement('p', null, user.name));
