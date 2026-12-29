import { X } from 'lucide-react';

const Modal = ({ title, onClose, children, width = 680 }) => (
  <div className="modal-backdrop" onClick={onClose}>
    <div className="modal" style={{ maxWidth: width }} onClick={(e) => e.stopPropagation()}>
      <div className="modal-header">
        <h3 style={{ fontSize: 16, fontWeight: 700 }}>{title}</h3>
        <button className="icon-btn" style={{ width: 32, height: 32 }} onClick={onClose} aria-label="Close modal">
          <X size={16} />
        </button>
      </div>
      {children}
    </div>
  </div>
);

export default Modal;
