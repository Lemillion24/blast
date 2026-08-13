package msg

// MessageType identifie le type de panel cible pour le routage.
type MessageType int

const (
	MsgTypeUnknown MessageType = iota
	MsgTypeMonitor
	MsgTypeNetwork
	MsgTypeSecurity
	MsgTypeForensic
	MsgTypeLogs
	MsgTypeAgent
)
