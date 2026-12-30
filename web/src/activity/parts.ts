// Small markup pieces shared by more than one activity view.
export function activityButton(name: string): string {
  return `<div class="load-more"><button type="button" class="secondary" data-activity-action="${name}">Load more</button></div>`;
}
