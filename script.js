const yesBtn = document.getElementById("yesBtn");
const noBtn = document.getElementById("noBtn");
const msg = document.getElementById("message");
const noTexts = [
  "No",
  "r u sure?",
  "really?",
  "please?",
  "Don't do this 😭",
  "LAST  CHANCE 😳",
  "Okay fine..."
];

let noScale = 1;
let dartCount = 0;
let noTextIndex = 0;

// YES → show message + hearts burst
yesBtn.addEventListener("click", () => {
  msg.classList.add("show");
  heartBurst();
document.getElementById("gif").src ="sc.gif";

});

// NO → dart around a few times + shrink slowly
noBtn.addEventListener("click", () => {
  // change text
  noTextIndex++;
  if (noTextIndex >= noTexts.length) {
    noTextIndex = noTexts.length - 1;
  }
  noBtn.textContent = noTexts[noTextIndex];

  // shrink slowly
  noScale -= 0.08;
  if (noScale < 0.55) noScale = 0.55;
  noBtn.style.transform = `scale(${noScale})`;

  // dart around a few times
  dartCount++;
  if (dartCount <= 5) {
    dartNoButton();
  }
});

noBtn.addEventListener("click", () => {
  dartCount++;

  // shrink slower
  noScale -= 0.08;       // experiment: 0.05 (slower) to 0.12 (faster)
  if (noScale < 0.55) noScale = 0.55;
  noBtn.style.transform = `scale(${noScale})`;

  // dart around (first few clicks)
  if (dartCount <= 10) {
    dartNoButton();
  }
});

// make the "No" button jump to a random spot near center
function dartNoButton() {
  // position fixed so it can move freely on screen
  noBtn.style.position = "fixed";

  const padding = 20;
  const btnRect = noBtn.getBoundingClientRect();
  const maxX = window.innerWidth - btnRect.width - padding;
  const maxY = window.innerHeight - btnRect.height - padding;

  // keep it generally in upper/middle region (optional vibes)
  const minY = 140;
  const y = rand(minY, Math.max(minY, maxY));
  const x = rand(padding, maxX);

  noBtn.style.left = `${x}px`;
  noBtn.style.top = `${y}px`;
}

function rand(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

/* HEARTS (instead of confetti)
   This uses canvas-confetti but with heart shapes + pink/red colors.
*/
function heartBurst() {
  const end = Date.now() + 1300;

  (function frame() {
    confetti({
      particleCount: 10,
      spread: 70,
      startVelocity: 35,
      gravity: 0.9,
      scalar: 1.1,
      origin: { y: 0.6 },
      shapes: ["heart"],
      colors: ["#ff4d6d", "#ff85a1", "#e6004c", "#ffb3c1"]
    });

    if (Date.now() < end) requestAnimationFrame(frame);
  })();
}
