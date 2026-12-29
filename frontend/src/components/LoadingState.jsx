const LoadingState = ({ message = 'Loading security telemetry...' }) => (
  <div className="loading-box">
    <div className="spinner" />
    <span style={{ fontSize: 13 }}>{message}</span>
  </div>
);

export default LoadingState;
