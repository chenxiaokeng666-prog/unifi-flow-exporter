package poller

// Remembered returns the number of records currently held in memory.
func (p *Poller) Remembered() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.st.Counts)
}
