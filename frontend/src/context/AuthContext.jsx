import React, { createContext, useContext, useState, useEffect } from 'react';
import api from '../api/client';

const AuthContext = createContext();

export const AuthProvider = ({ children }) => {
  const [user, setUser] = useState(null);
  const [token, setToken] = useState(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    // Check if token and user exist in localStorage on initial mount
    const savedToken = localStorage.getItem('compliance_token');
    const savedUser = localStorage.getItem('compliance_user');

    if (savedToken && savedUser) {
      try {
        setToken(savedToken);
        setUser(JSON.parse(savedUser));
      } catch (err) {
        console.error('Error parsing stored user data:', err);
        localStorage.removeItem('compliance_token');
        localStorage.removeItem('compliance_user');
      }
    }
    setLoading(false);
  }, []);

  const login = async (email, password) => {
    try {
      const response = await api.post('/auth/login', {
        user_email: email,
        password: password,
      });

      const { access_token, user: userData } = response.data;
      setToken(access_token);
      setUser(userData);

      localStorage.setItem('compliance_token', access_token);
      localStorage.setItem('compliance_user', JSON.stringify(userData));

      return { success: true };
    } catch (error) {
      const message =
        error.response?.data?.detail || 'Invalid email or password. Please try again.';
      return { success: false, error: message };
    }
  };

  const logout = () => {
    setToken(null);
    setUser(null);
    localStorage.removeItem('compliance_token');
    localStorage.removeItem('compliance_user');
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        isAuthenticated: !!token,
        loading,
        login,
        logout,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
};

export const useAuth = () => {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
};

