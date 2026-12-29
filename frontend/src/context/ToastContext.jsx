import { createContext, useCallback, useContext, useState } from 'react';
import { CheckCircle2, AlertTriangle, XCircle, Info } from 'lucide-react';

const ToastContext = createContext(null);

export const ToastProvider = ({ children }) => {
  const [toasts, setToasts] = useState([]);

  const addToast = useCallback((message, type = 'info') => {
    const id = `${Date.now()}-${Math.random()}`;
    setToasts((prev) => [...prev, { id, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 4200);
  }, []);

  const iconFor = (type) => {
    if (type === 'success') return <CheckCircle2 size={17} color="#10b981" />;
    if (type === 'error') return <XCircle size={17} color="#ef4444" />;
    if (type === 'warning') return <AlertTriangle size={17} color="#f59e0b" />;
    return <Info size={17} color="#06e6ff" />;
  };

  return (
    <ToastContext.Provider value={{
      success: (m) => addToast(m, 'success'),
      error: (m) => addToast(m, 'error'),
      warning: (m) => addToast(m, 'warning'),
      info: (m) => addToast(m, 'info'),
    }}>
      {children}
      <div className="toast-container">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.type}`}>
            {iconFor(t.type)}
            <span>{t.message}</span>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
};

export const useToast = () => useContext(ToastContext);
