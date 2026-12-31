package aiadvisor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
)

const maxResponseBytes = 4 << 20 // 4 MiB cap on upstream AI responses

var (
	ErrEmptyPrompt     = errors.New("aiadvisor: prompt content cannot be empty")
	ErrProviderFailed  = errors.New("aiadvisor: remote inference call failed")
	ErrInvalidResponse = errors.New("aiadvisor: malformed response from upstream AI")
)

// Role constants for chat completions.
const (
	RoleSystem    = "system"
	RoleUser      = "user"
	RoleAssistant = "assistant"
)

// Message represents a single turn in a conversational completion.
type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// TokenUsage holds token consumption metadata.
type TokenUsage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

// Request contains the payload for an AI completion.
type Request struct {
	Model        string    `json:"model"`
	SystemPrompt string    `json:"system_prompt,omitempty"`
	Messages     []Message `json:"messages"`
	Temperature  float64   `json:"temperature,omitempty"`
	MaxTokens    int       `json:"max_tokens,omitempty"`
}

// Response represents the completed AI completion.
type Response struct {
	Content      string     `json:"content"`
	Model        string     `json:"model"`
	FinishReason string     `json:"finish_reason,omitempty"`
	Usage        TokenUsage `json:"usage"`
}

// Provider defines the pluggable interface for BYO-AI LLM inference engines.
type Provider interface {
	Name() string
	Complete(ctx context.Context, req Request) (*Response, error)
}

// NewProviderFromEnv inspects environment variables and returns the most suitable BYO-AI Provider.
// Falls back to MockProvider if no cloud API keys or local Ollama host are configured.
func NewProviderFromEnv() Provider {
	if key := os.Getenv("GEMINI_API_KEY"); key != "" {
		return NewGeminiProvider(key, os.Getenv("GEMINI_MODEL"))
	}
	if key := os.Getenv("ANTHROPIC_API_KEY"); key != "" {
		return NewClaudeProvider(key, os.Getenv("ANTHROPIC_MODEL"))
	}
	if key := os.Getenv("OPENAI_API_KEY"); key != "" {
		return NewOpenAIProvider(key, os.Getenv("OPENAI_MODEL"), os.Getenv("OPENAI_BASE_URL"))
	}
	if host := os.Getenv("OLLAMA_HOST"); host != "" {
		model := os.Getenv("OLLAMA_MODEL")
		if model == "" {
			model = "llama3"
		}
		return NewOllamaProvider(host, model)
	}
	return NewMockProvider(
		"local-argus-advisor",
		"Recommendation: Store raw API tokens in Locksmith or hardware enclave; scrub plaintext files.",
	)
}

func resolveModel(reqModel, defaultModel string) string {
	if reqModel == "" || reqModel == "auto" {
		return defaultModel
	}
	return reqModel
}

// --- OpenAI-compatible Provider ---

type MockProvider struct {
	mu            sync.RWMutex
	name          string
	customReplies map[string]string
	defaultReply  string
	callCount     int
}

func NewMockProvider(name, defaultReply string) *MockProvider {
	if name == "" {
		name = "mock"
	}
	if defaultReply == "" {
		defaultReply = "Mock completion successfully processed."
	}
	return &MockProvider{
		name:          name,
		customReplies: make(map[string]string),
		defaultReply:  defaultReply,
	}
}

func (m *MockProvider) Name() string { return m.name }

func (m *MockProvider) SetReply(matchSubstring, reply string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.customReplies[matchSubstring] = reply
}

func (m *MockProvider) CallCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.callCount
}

func (m *MockProvider) Complete(ctx context.Context, req Request) (*Response, error) {
	m.mu.Lock()
	m.callCount++
	m.mu.Unlock()

	if len(req.Messages) == 0 {
		return nil, ErrEmptyPrompt
	}

	lastMsg := req.Messages[len(req.Messages)-1].Content

	m.mu.RLock()
	defer m.mu.RUnlock()

	reply := m.defaultReply
	for match, custom := range m.customReplies {
		if strings.Contains(lastMsg, match) {
			reply = custom
			break
		}
	}

	return &Response{
		Content:      reply,
		Model:        fmt.Sprintf("%s-v1", m.name),
		FinishReason: "stop",
		Usage: TokenUsage{
			InputTokens:  len(lastMsg) / 4,
			OutputTokens: len(reply) / 4,
		},
	}, nil
}
