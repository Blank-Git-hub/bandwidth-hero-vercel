export default function shouldCompress(req, buffer, memoryGovernor) {
  const { originType } = req.opts || {};

  if (!originType || !Buffer.isBuffer(buffer) || buffer.length === 0) {
    return false;
  }

  if (!originType.startsWith('image/')) {
    return false;
  }

  // Adaptive: let the memory governor decide if we have room
  if (memoryGovernor) {
    const budget = memoryGovernor.getDownloadBudget();
    if (buffer.length > budget) {
      return false;
    }
  }

  return true;
}
