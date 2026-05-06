package browser

import (
	"fmt"
	"math/rand"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/proto"
	"github.com/router-for-me/credential-extractor/internal/utils"
)

// HumanType types text in a human-like manner with random delays
func HumanType(page *rod.Page, selector, text string) error {
	utils.GetLogger().Debugf("Typing into selector: %s", selector)

	// Wait for element
	elem, err := page.Timeout(10 * time.Second).Element(selector)
	if err != nil {
		return fmt.Errorf("element not found: %s: %w", selector, err)
	}

	// Focus on element
	if err := elem.Focus(); err != nil {
		return fmt.Errorf("failed to focus element: %w", err)
	}

	// Random delay before typing
	RandomDelay(200*time.Millisecond, 500*time.Millisecond)

	// Type each character with random delay
	for _, char := range text {
		if err := elem.Input(string(char)); err != nil {
			return fmt.Errorf("failed to type character: %w", err)
		}
		// Random delay between keystrokes (50-150ms)
		RandomDelay(50*time.Millisecond, 150*time.Millisecond)
	}

	return nil
}

// HumanClick clicks an element in a human-like manner
func HumanClick(page *rod.Page, selector string) error {
	utils.GetLogger().Debugf("Clicking selector: %s", selector)

	// Wait for element
	elem, err := page.Timeout(10 * time.Second).Element(selector)
	if err != nil {
		return fmt.Errorf("element not found: %s: %w", selector, err)
	}

	// Wait for element to be visible and stable
	if err := elem.WaitVisible(); err != nil {
		return fmt.Errorf("element not visible: %w", err)
	}

	// Random delay before clicking
	RandomDelay(300*time.Millisecond, 700*time.Millisecond)

	// Move mouse to element (human-like)
	if err := elem.MoveMouseOut(); err != nil {
		utils.GetLogger().Warnf("Failed to move mouse: %v", err)
	}

	// Click
	if err := elem.Click(proto.InputMouseButtonLeft, 1); err != nil {
		return fmt.Errorf("failed to click: %w", err)
	}

	return nil
}

// HumanScroll scrolls the page in a human-like manner
func HumanScroll(page *rod.Page, direction string, amount int) error {
	utils.GetLogger().Debugf("Scrolling %s by %d", direction, amount)

	deltaY := 0
	if direction == "down" {
		deltaY = amount
	} else if direction == "up" {
		deltaY = -amount
	}

	// Scroll in small increments
	steps := 5
	stepAmount := deltaY / steps

	for i := 0; i < steps; i++ {
		if err := page.Mouse.Scroll(0, float64(stepAmount), steps); err != nil {
			return fmt.Errorf("failed to scroll: %w", err)
		}
		RandomDelay(100*time.Millisecond, 300*time.Millisecond)
	}

	return nil
}

// WaitForNavigation waits for navigation to complete
func WaitForNavigation(page *rod.Page, timeout time.Duration) error {
	utils.GetLogger().Debug("Waiting for navigation...")

	wait := page.Timeout(timeout).WaitNavigation(proto.PageLifecycleEventNameNetworkIdle)
	wait()

	return nil
}

// WaitForElement waits for an element to appear
func WaitForElement(page *rod.Page, selector string, timeout time.Duration) (*rod.Element, error) {
	utils.GetLogger().Debugf("Waiting for element: %s", selector)

	elem, err := page.Timeout(timeout).Element(selector)
	if err != nil {
		return nil, fmt.Errorf("element not found: %s: %w", selector, err)
	}

	return elem, nil
}

// RandomDelay adds a random delay between min and max duration
func RandomDelay(min, max time.Duration) {
	if max <= min {
		time.Sleep(min)
		return
	}

	delay := min + time.Duration(rand.Int63n(int64(max-min)))
	time.Sleep(delay)
}

// SimulateHumanBehavior simulates random human-like behavior on the page
func SimulateHumanBehavior(page *rod.Page) error {
	utils.GetLogger().Debug("Simulating human behavior...")

	// Random scroll
	if rand.Float32() < 0.5 {
		direction := "down"
		if rand.Float32() < 0.5 {
			direction = "up"
		}
		amount := rand.Intn(300) + 100
		if err := HumanScroll(page, direction, amount); err != nil {
			utils.GetLogger().Warnf("Failed to scroll: %v", err)
		}
	}

	// Random delay
	RandomDelay(500*time.Millisecond, 2*time.Second)

	// Random mouse movement
	if rand.Float32() < 0.3 {
		x := rand.Float64() * 1000
		y := rand.Float64() * 800
		if err := page.Mouse.MoveTo(proto.Point{X: x, Y: y}); err != nil {
			utils.GetLogger().Warnf("Failed to move mouse: %v", err)
		}
	}

	return nil
}
