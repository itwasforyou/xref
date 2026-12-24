import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './themes/tokens.css';
import './themes/base.css';
import './themes/layout.css';
import './themes/views.css';
import App from './App';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
